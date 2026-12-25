//! Loading and validating the checked-in offline golden corpus.

use crate::abi::{AbiItem, AbiParam};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Component, Path};

/// Permissive SPDX licenses allowed for in-git bytecode per `ARCHITECTURE.md`.
pub const ALLOWED_LICENSES: &[&str] = &[
    "MIT",
    "Apache-2.0",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "CC0-1.0",
    "Unlicense",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    pub schema_version: u32,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default, rename = "contract")]
    pub contracts: Vec<ManifestEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestEntry {
    pub id: String,
    pub name: String,
    pub path: String,
    pub compiler_family: String,
    pub compiler_version: String,
    #[serde(default)]
    pub via_ir: bool,
    #[serde(default)]
    pub category: String,
    #[serde(default)]
    pub proxy_kind: Option<String>,
    #[serde(default)]
    pub license: String,
    #[serde(default)]
    pub provenance: String,
    #[serde(default)]
    pub codehash: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
}

/// One per-contract JSON file: runtime bytecode plus expected ground-truth ABI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractFile {
    pub name: String,
    pub bytecode: String,
    pub abi: Vec<AbiItem>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoldenContract {
    pub entry: ManifestEntry,
    pub bytecode: Vec<u8>,
    pub abi: Vec<AbiItem>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoldenCorpus {
    pub manifest: Manifest,
    pub contracts: Vec<GoldenContract>,
}

const KNOWN_ABI_ITEM_TYPES: &[&str] = &[
    "function",
    "constructor",
    "fallback",
    "receive",
    "event",
    "error",
];

fn validate_abi_param(param: &AbiParam, context: &str) -> Result<()> {
    if param.abi_type.trim().is_empty() {
        bail!("{context} has a parameter with an empty type");
    }
    if let Some(suffix) = param.abi_type.strip_prefix("tuple") {
        if !(suffix.is_empty() || suffix.starts_with('[')) {
            bail!("{context} has invalid tuple type `{}`", param.abi_type);
        }
        if param.components.is_empty() {
            bail!(
                "{context} tuple type `{}` has no components",
                param.abi_type
            );
        }
        for component in &param.components {
            validate_abi_param(component, context)?;
        }
    }
    Ok(())
}

/// Reject structurally malformed ABI items that would otherwise be silently ignored or produce
/// bogus canonical signatures during scoring.
pub(crate) fn validate_abi(abi: &[AbiItem]) -> Result<()> {
    for (index, item) in abi.iter().enumerate() {
        let context = format!("ABI item #{index}");
        if !KNOWN_ABI_ITEM_TYPES.contains(&item.item_type.as_str()) {
            bail!("{context} has missing or unknown type `{}`", item.item_type);
        }
        if matches!(item.item_type.as_str(), "function" | "event" | "error")
            && item.name.trim().is_empty()
        {
            bail!("{context} ({}) has an empty name", item.item_type);
        }
        if let Some(state_mutability) = &item.state_mutability {
            let normalized = state_mutability.to_ascii_lowercase();
            if !matches!(
                normalized.as_str(),
                "pure" | "view" | "nonpayable" | "payable"
            ) {
                bail!("{context} has invalid stateMutability `{state_mutability}`");
            }
        }
        for input in &item.inputs {
            validate_abi_param(input, &format!("{context} input"))?;
        }
    }
    Ok(())
}

/// Load and validate `manifest.toml` and every referenced contract file under `corpus_dir`.
///
/// Validation is intentionally strict: schema version, unique ids, permissive SPDX licenses,
/// no path traversal, matching contract names, decodable bytecode, and optional codehash
/// integrity checks.
pub fn load_corpus(corpus_dir: &Path) -> Result<GoldenCorpus> {
    let manifest_path = corpus_dir.join("manifest.toml");
    let manifest_text = fs::read_to_string(&manifest_path)
        .with_context(|| format!("read manifest {}", manifest_path.display()))?;
    let manifest: Manifest = toml::from_str(&manifest_text)
        .with_context(|| format!("parse manifest {}", manifest_path.display()))?;

    if manifest.schema_version != 1 {
        bail!(
            "unsupported golden corpus manifest schema_version {} (expected 1)",
            manifest.schema_version
        );
    }
    if manifest.contracts.is_empty() {
        bail!("golden corpus manifest contains no contracts");
    }

    let mut seen_ids = BTreeSet::new();
    let mut contracts = Vec::with_capacity(manifest.contracts.len());
    for entry in &manifest.contracts {
        if !seen_ids.insert(entry.id.clone()) {
            bail!("duplicate golden corpus contract id `{}`", entry.id);
        }
        if !ALLOWED_LICENSES.contains(&entry.license.as_str()) {
            bail!(
                "golden contract `{}` has non-permissive license `{}`",
                entry.id,
                entry.license
            );
        }
        if entry.provenance.trim().is_empty() {
            bail!("golden contract `{}` must record provenance", entry.id);
        }
        if entry.compiler_family.trim().is_empty() || entry.compiler_version.trim().is_empty() {
            bail!(
                "golden contract `{}` must record compiler family and version",
                entry.id
            );
        }

        let rel = Path::new(&entry.path);
        if rel.is_absolute()
            || rel.components().any(|component| {
                matches!(
                    component,
                    Component::ParentDir | Component::RootDir | Component::Prefix(_)
                )
            })
        {
            bail!(
                "golden contract `{}` path `{}` escapes the corpus directory",
                entry.id,
                entry.path
            );
        }
        let contract_path = corpus_dir.join(rel);
        let contract_text = fs::read_to_string(&contract_path)
            .with_context(|| format!("read golden contract {}", contract_path.display()))?;
        let file: ContractFile = serde_json::from_str(&contract_text)
            .with_context(|| format!("parse golden contract {}", contract_path.display()))?;
        if file.name != entry.name {
            bail!(
                "golden contract `{}` name mismatch: manifest `{}` vs file `{}`",
                entry.id,
                entry.name,
                file.name
            );
        }
        validate_abi(&file.abi)
            .with_context(|| format!("invalid ABI for golden contract `{}`", entry.id))?;

        let bytecode = evm_re::decode_hex_bytecode(&file.bytecode)
            .with_context(|| format!("decode bytecode for golden contract `{}`", entry.id))?;
        if bytecode.is_empty() {
            bail!("golden contract `{}` has empty bytecode", entry.id);
        }
        let codehash = evm_re::keccak256_hex(&bytecode);
        if let Some(expected) = &entry.codehash
            && expected.to_ascii_lowercase() != codehash
        {
            bail!(
                "golden contract `{}` codehash mismatch: manifest {} vs computed {}",
                entry.id,
                expected,
                codehash
            );
        }

        contracts.push(GoldenContract {
            entry: entry.clone(),
            bytecode,
            abi: file.abi,
        });
    }

    Ok(GoldenCorpus {
        manifest,
        contracts,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_corpus_dir(label: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "evm-eval-test-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(dir.join("contracts")).unwrap();
        dir
    }

    fn write_contract(dir: &Path, entry: &str, contract_name: &str) {
        let contract = serde_json::json!({
            "name": contract_name,
            "bytecode": "0x60006000f3",
            "abi": []
        });
        fs::write(
            dir.join("contracts/simple.json"),
            serde_json::to_string_pretty(&contract).unwrap(),
        )
        .unwrap();
        fs::write(
            dir.join("manifest.toml"),
            format!(
                "schema_version = 1\n\n[[contract]]\nid = \"simple\"\nname = \"{contract_name}\"\npath = \"contracts/simple.json\"\ncompiler_family = \"solidity\"\ncompiler_version = \"0.8.24\"\nlicense = \"MIT\"\nprovenance = \"synthetic\"\n{entry}"
            ),
        )
        .unwrap();
    }

    #[test]
    fn loads_valid_minimal_corpus() {
        let dir = temp_corpus_dir("valid");
        write_contract(&dir, "", "Simple");
        let corpus = load_corpus(&dir).unwrap();
        assert_eq!(corpus.contracts.len(), 1);
        assert_eq!(corpus.contracts[0].entry.id, "simple");
        assert_eq!(
            corpus.contracts[0].bytecode,
            vec![0x60, 0x00, 0x60, 0x00, 0xf3]
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn rejects_non_permissive_license() {
        let dir = temp_corpus_dir("license");
        write_contract(&dir, "license = \"GPL-3.0\"\n", "Simple");
        // Replace the duplicate license key by writing a valid manifest with GPL only.
        let manifest = fs::read_to_string(dir.join("manifest.toml")).unwrap();
        let manifest = manifest.replace("license = \"MIT\"\nprovenance", "provenance");
        fs::write(dir.join("manifest.toml"), manifest).unwrap();
        let err = load_corpus(&dir).unwrap_err().to_string();
        assert!(err.contains("non-permissive license"), "{err}");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn rejects_parent_directory_traversal() {
        let dir = temp_corpus_dir("traversal");
        write_contract(&dir, "", "Simple");
        let manifest = fs::read_to_string(dir.join("manifest.toml")).unwrap();
        let manifest = manifest.replace("contracts/simple.json", "../escape.json");
        fs::write(dir.join("manifest.toml"), manifest).unwrap();
        let err = load_corpus(&dir).unwrap_err().to_string();
        assert!(err.contains("escapes the corpus directory"), "{err}");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn rejects_codehash_mismatch() {
        let dir = temp_corpus_dir("codehash");
        write_contract(
            &dir,
            "codehash = \"0x0000000000000000000000000000000000000000000000000000000000000000\"\n",
            "Simple",
        );
        let err = load_corpus(&dir).unwrap_err().to_string();
        assert!(err.contains("codehash mismatch"), "{err}");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn rejects_path_traversal() {
        let dir = temp_corpus_dir("path");
        write_contract(&dir, "", "Simple");
        let manifest = fs::read_to_string(dir.join("manifest.toml")).unwrap();
        fs::write(
            dir.join("manifest.toml"),
            manifest.replace("contracts/simple.json", "/etc/passwd"),
        )
        .unwrap();
        assert!(load_corpus(&dir).is_err());
        let _ = fs::remove_dir_all(dir);
    }

    fn write_raw_contract(dir: &Path, contract_text: &str) {
        fs::write(dir.join("contracts/simple.json"), contract_text).unwrap();
    }

    #[test]
    fn rejects_malformed_contract_json() {
        let dir = temp_corpus_dir("malformed-json");
        write_contract(&dir, "", "Simple");
        write_raw_contract(&dir, "{ \"name\": \"Simple\", \"bytecode\": \"0x6000\", ");
        let err = load_corpus(&dir).unwrap_err().to_string();
        assert!(err.contains("parse golden contract"), "{err}");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn rejects_malformed_abi_items_and_parameters() {
        let cases = [
            (
                r#"{"name":"Simple","bytecode":"0x6000","abi":[{"name":"f","inputs":[]}]}"#,
                "missing or unknown type",
            ),
            (
                r#"{"name":"Simple","bytecode":"0x6000","abi":[{"type":"function","name":"","inputs":[]}]}"#,
                "empty name",
            ),
            (
                r#"{"name":"Simple","bytecode":"0x6000","abi":[{"type":"function","name":"f","inputs":[{"name":"x"}],"stateMutability":"view"}]}"#,
                "empty type",
            ),
            (
                r#"{"name":"Simple","bytecode":"0x6000","abi":[{"type":"function","name":"f","inputs":[{"name":"x","type":"tuple"}],"stateMutability":"view"}]}"#,
                "no components",
            ),
            (
                r#"{"name":"Simple","bytecode":"0x6000","abi":[{"type":"function","name":"f","inputs":[],"stateMutability":"bogus"}]}"#,
                "invalid stateMutability",
            ),
            (
                r#"{"name":"Simple","bytecode":"0x6000","abi":[{"type":"function","name":"f","inputs":[{"type":"tuplefoo"}]}]}"#,
                "invalid tuple type",
            ),
        ];
        for (index, (json, expected)) in cases.iter().enumerate() {
            let dir = temp_corpus_dir(&format!("malformed-abi-{index}"));
            write_contract(&dir, "", "Simple");
            write_raw_contract(&dir, json);
            let err = load_corpus(&dir).unwrap_err();
            let err = format!("{err:#}");
            assert!(err.contains(expected), "case {index}: {err}");
            let _ = fs::remove_dir_all(dir);
        }
    }

    #[test]
    fn rejects_unsupported_schema_version_and_empty_manifest() {
        let dir = temp_corpus_dir("schema");
        write_contract(&dir, "", "Simple");
        let manifest = fs::read_to_string(dir.join("manifest.toml")).unwrap();
        fs::write(
            dir.join("manifest.toml"),
            manifest.replace("schema_version = 1", "schema_version = 2"),
        )
        .unwrap();
        let err = load_corpus(&dir).unwrap_err().to_string();
        assert!(
            err.contains("unsupported golden corpus manifest schema_version 2"),
            "{err}"
        );
        let _ = fs::remove_dir_all(dir);

        let dir = temp_corpus_dir("empty-manifest");
        fs::write(dir.join("manifest.toml"), "schema_version = 1\n").unwrap();
        let err = load_corpus(&dir).unwrap_err().to_string();
        assert!(err.contains("contains no contracts"), "{err}");
        let _ = fs::remove_dir_all(dir);
    }
}
