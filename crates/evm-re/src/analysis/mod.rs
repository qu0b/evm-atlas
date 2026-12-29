//! The versioned `ContractAnalysis` envelope and forward-only JSON migration.
//!
//! Readers of stored analyses call [`ContractAnalysis::from_json`]: older JSON migrates forward
//! in memory, and JSON newer than [`ANALYSIS_VERSION`] fails with [`SchemaError::TooNew`].
//! Legacy JSON without `analysis_version` is v1.

use crate::ir::SymbolicSummary;
use crate::metadata::ContractMetadata;
use crate::proxy::ProxyInfo;
use crate::selector::DispatchAnalysis;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;

/// Current `ContractAnalysis` schema version.
pub const ANALYSIS_VERSION: u32 = 2;

/// Complete Stage 1+2 static & symbolic reverse-engineering report for a single runtime bytecode.
///
/// The envelope fields default on plain `serde` deserialization so stored v1 JSON still parses;
/// use [`ContractAnalysis::from_json`] to also migrate and to refuse newer versions.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContractAnalysis {
    #[serde(default = "legacy_version")]
    pub analysis_version: u32,
    /// The engine that produced this analysis; `None` for analyses migrated from v1.
    #[serde(default)]
    pub engine: Option<EngineStamp>,
    pub codehash: String,
    pub raw_len: usize,
    pub exec_len: usize,
    pub instruction_count: usize,
    pub block_count: usize,
    pub valid_jumpdest_count: usize,
    pub dynamic_jump_block_count: usize,
    pub metadata: Option<ContractMetadata>,
    pub proxy: ProxyInfo,
    pub dispatch: DispatchAnalysis,
    pub symbolic: SymbolicSummary,
    /// Output of Stage 3/4 extension passes, keyed by pass id.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub sections: BTreeMap<String, Section>,
    /// Pass errors and caught panics from the run that produced this analysis.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<Diagnostic>,
}

fn legacy_version() -> u32 {
    1
}

/// Identifies the engine build and pass set that produced an analysis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineStamp {
    pub crate_version: String,
    /// 16 lowercase hex chars over the analysis version, the source of the engine, and every pass id
    /// and version.
    pub fingerprint: String,
}

/// One extension pass's output.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Section {
    /// The producing pass's version.
    pub version: u32,
    pub data: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Diagnostic {
    /// Id of the pass the diagnostic is about.
    pub pass: String,
    pub kind: DiagnosticKind,
    pub message: String,
}

/// A new kind needs no new [`ANALYSIS_VERSION`], because the rest of the report means the same with it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticKind {
    /// The pass returned an error; its changes were rolled back.
    Error,
    /// The pass stopped at one of its limits. Its output is kept, but may lack something.
    ExplorationCap,
    /// The pass panicked; its changes were rolled back.
    Panic,
    /// The pass did not run because a pass it requires failed or was skipped.
    SkippedDependency,
    /// A call may run into an opcode that the engine does not know. The report is right for a fork without this opcode.
    UndefinedOpcode,
    /// The name of a kind that this engine does not know, in a report of a later one. No pass writes it.
    #[serde(untagged)]
    Other(String),
}

#[derive(Debug)]
pub enum SchemaError {
    /// The JSON was written by a newer engine than this one.
    TooNew { found: u64, supported: u32 },
    /// The JSON is not a valid analysis of any known version.
    Invalid(String),
}

impl fmt::Display for SchemaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooNew { found, supported } => write!(
                f,
                "analysis_version {found} is newer than this engine supports ({supported})"
            ),
            Self::Invalid(msg) => write!(f, "invalid analysis JSON: {msg}"),
        }
    }
}

impl std::error::Error for SchemaError {}

impl ContractAnalysis {
    /// Parse an analysis of any version up to [`ANALYSIS_VERSION`], migrating it forward.
    pub fn from_json(json: &str) -> Result<Self, SchemaError> {
        let invalid = |e: serde_json::Error| SchemaError::Invalid(e.to_string());
        let mut value: serde_json::Value = serde_json::from_str(json).map_err(invalid)?;
        let obj = value
            .as_object_mut()
            .ok_or_else(|| SchemaError::Invalid("not a JSON object".into()))?;
        let found = match obj.get("analysis_version") {
            None => 1,
            Some(v) => v
                .as_u64()
                .filter(|&v| v >= 1)
                .ok_or_else(|| SchemaError::Invalid(format!("bad analysis_version {v}")))?,
        };
        if found > u64::from(ANALYSIS_VERSION) {
            return Err(SchemaError::TooNew {
                found,
                supported: ANALYSIS_VERSION,
            });
        }
        // One step per version; each step rewrites the JSON of version `v` into `v + 1`.
        for v in found..u64::from(ANALYSIS_VERSION) {
            match v {
                1 => {
                    obj.insert("engine".into(), serde_json::Value::Null);
                }
                _ => unreachable!("every version below ANALYSIS_VERSION has a migration step"),
            }
        }
        obj.insert("analysis_version".into(), ANALYSIS_VERSION.into());
        serde_json::from_value(value).map_err(invalid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const V1: &str = include_str!("testdata/analysis_v1.json");

    #[test]
    fn v1_sample_migrates_to_v2_preserving_every_field() {
        let migrated = ContractAnalysis::from_json(V1).expect("v1 migrates");
        assert_eq!(migrated.analysis_version, ANALYSIS_VERSION);
        assert_eq!(migrated.engine, None);
        assert!(migrated.sections.is_empty() && migrated.diagnostics.is_empty());
        assert_eq!(migrated.dispatch.functions[0].selector, "0x18160ddd");

        let mut out = serde_json::to_value(&migrated).unwrap();
        let out = out.as_object_mut().unwrap();
        assert_eq!(out.remove("analysis_version"), Some(2.into()));
        assert_eq!(out.remove("engine"), Some(serde_json::Value::Null));
        let v1: serde_json::Value = serde_json::from_str(V1).unwrap();
        assert_eq!(&serde_json::Value::Object(out.clone()), &v1);
    }

    /// The engine wrote it for a small contract. `static_target`, `targets_incomplete`, `swarm_hex`, the section, and the
    /// diagnostic are added by hand, so that each field of version 2 has a value that a reader could lose.
    const V2: &str = include_str!("testdata/analysis_v2.json");

    #[test]
    fn v2_sample_keeps_every_field() {
        let stored: serde_json::Value = serde_json::from_str(V2).unwrap();
        let read = ContractAnalysis::from_json(V2).unwrap();
        assert_eq!(serde_json::to_value(read).unwrap(), stored);
    }

    #[test]
    fn v2_kinds_keep_their_names() {
        let kinds_of_proxies = [
            "none",
            "eip1167_minimal_proxy",
            "eip7702_delegation",
            "eip1967_transparent_or_uups",
            "eip1967_beacon_proxy",
            "eip1822_uups",
            "zeppelin_os_legacy_proxy",
            "eip2535_diamond",
            "custom_delegatecall_proxy",
        ];
        for (field, names) in [
            ("/proxy/kind", &kinds_of_proxies[..]),
            (
                "/dispatch/functions/0/mutability",
                &["pure", "view", "nonpayable", "payable"],
            ),
            (
                "/symbolic/storage_slots/0/access",
                &["read", "write", "read_write"],
            ),
        ] {
            let mut stored: serde_json::Value = serde_json::from_str(V2).unwrap();
            for name in names {
                *stored.pointer_mut(field).unwrap() = (*name).into();
                let read = ContractAnalysis::from_json(&stored.to_string()).unwrap();
                assert_eq!(serde_json::to_value(read).unwrap(), stored, "{name}");
            }
        }
    }

    #[test]
    fn newer_version_is_refused() {
        let mut v: serde_json::Value = serde_json::from_str(V1).unwrap();
        v["analysis_version"] = 99.into();
        match ContractAnalysis::from_json(&v.to_string()) {
            Err(SchemaError::TooNew {
                found: 99,
                supported: ANALYSIS_VERSION,
            }) => {}
            other => panic!("expected TooNew, got {other:?}"),
        }
    }

    #[test]
    fn current_version_round_trips() {
        let mut a = ContractAnalysis::from_json(V1).unwrap();
        a.engine = Some(EngineStamp {
            crate_version: "0.1.0".into(),
            fingerprint: "0123456789abcdef".into(),
        });
        a.diagnostics.push(Diagnostic {
            pass: "proxy".into(),
            kind: DiagnosticKind::Panic,
            message: "boom".into(),
        });
        let json = serde_json::to_string(&a).unwrap();
        let back = ContractAnalysis::from_json(&json).unwrap();
        assert_eq!(serde_json::to_string(&back).unwrap(), json);
    }

    #[test]
    fn malformed_versions_are_invalid() {
        for bad in [
            r#"{"analysis_version": 0}"#,
            r#"{"analysis_version": "2"}"#,
            "[]",
        ] {
            assert!(
                matches!(
                    ContractAnalysis::from_json(bad),
                    Err(SchemaError::Invalid(_))
                ),
                "{bad}"
            );
        }
    }
}
