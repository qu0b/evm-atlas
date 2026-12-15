//! Versioned `ContractAnalysis` envelope and forward-only JSON migrations.
//!
//! Every serialized analysis carries `analysis_version` (currently [`ANALYSIS_VERSION`]) and an
//! [`EngineStamp`] describing the producing engine. Stage 3/4 pass outputs live in `sections`
//! and pass failures / exploration caps / caught panics are recorded in `diagnostics`.
//!
//! Readers should use [`ContractAnalysis::from_json`], which migrates legacy v0.1/v1 JSON forward
//! in memory and rejects newer schema versions with [`SchemaError::TooNew`].

use crate::ir::SymbolicSummary;
use crate::metadata::ContractMetadata;
use crate::proxy::{ProxyInfo, ProxyKind};
use crate::selector::DispatchAnalysis;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fmt;

/// Current serialized `ContractAnalysis` schema version.
pub const ANALYSIS_VERSION: u32 = 2;

/// Version assigned to legacy v0.1 JSON documents that have no `analysis_version` field.
pub const LEGACY_ANALYSIS_VERSION: u32 = 1;

/// Error returned while reading, parsing, or migrating a `ContractAnalysis` document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SchemaError {
    /// The document is not valid JSON or does not match the expected shape.
    Json(String),
    /// The document was produced by a newer engine schema than this crate supports.
    TooNew { found: u64, supported: u32 },
    /// The document carries an unsupported (for example, zero) schema version.
    UnsupportedVersion { found: u32 },
    /// The `analysis_version` field has an invalid JSON type or value.
    InvalidVersion(String),
}

impl fmt::Display for SchemaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SchemaError::Json(msg) => write!(f, "invalid ContractAnalysis JSON: {msg}"),
            SchemaError::TooNew { found, supported } => write!(
                f,
                "ContractAnalysis schema version {found} is newer than supported version {supported}"
            ),
            SchemaError::UnsupportedVersion { found } => {
                write!(f, "unsupported ContractAnalysis schema version {found}")
            }
            SchemaError::InvalidVersion(msg) => {
                write!(f, "invalid ContractAnalysis analysis_version: {msg}")
            }
        }
    }
}

impl std::error::Error for SchemaError {}

impl From<serde_json::Error> for SchemaError {
    fn from(err: serde_json::Error) -> Self {
        SchemaError::Json(err.to_string())
    }
}

/// Engine provenance stamped onto every analysis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineStamp {
    /// `evm-re` crate version that produced the analysis.
    pub crate_version: String,
    /// Deterministic 16 lowercase hex character fingerprint over pass/idiom versions.
    pub fingerprint: String,
}

impl EngineStamp {
    /// Stamp describing the currently compiled engine.
    pub fn current() -> Self {
        Self {
            crate_version: env!("CARGO_PKG_VERSION").to_string(),
            fingerprint: crate::pipeline::engine_fingerprint(),
        }
    }
}

impl Default for EngineStamp {
    fn default() -> Self {
        Self::current()
    }
}

/// Marker trait for typed pass output stored inside a [`Section`].
pub trait SectionData: Serialize + DeserializeOwned {}
impl<T: Serialize + DeserializeOwned> SectionData for T {}

/// Versioned payload produced by a Stage 3/4 analysis pass.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Section {
    /// Schema version of this pass's section payload.
    #[serde(default = "default_section_version")]
    pub version: u32,
    /// Typed pass output encoded as JSON.
    pub data: Value,
}

const fn default_section_version() -> u32 {
    1
}

impl Section {
    /// Encode typed `data` as a section payload with `version`.
    pub fn new<T: Serialize>(version: u32, data: &T) -> Result<Self, SchemaError> {
        let value = serde_json::to_value(data)?;
        Ok(Self {
            version,
            data: value,
        })
    }

    /// Encode typed `data` as a version-1 section payload.
    pub fn from_data<T: Serialize>(data: &T) -> Result<Self, SchemaError> {
        Self::new(1, data)
    }

    /// Decode the typed payload stored in this section.
    pub fn decode<T: DeserializeOwned>(&self) -> Result<T, SchemaError> {
        Ok(serde_json::from_value(self.data.clone())?)
    }
}

/// Classification of a pipeline diagnostic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticKind {
    /// A pass returned a structured error.
    Error,
    /// A pass hit its exploration/state cap and degraded gracefully.
    ExplorationCap,
    /// A pass panicked; its partial output was rolled back.
    Panic,
    /// A pass did not run because one of its dependencies failed or was skipped.
    SkippedDependency,
}

impl DiagnosticKind {
    /// Stable lowercase snake_case name used in serialized diagnostics.
    pub fn as_str(self) -> &'static str {
        match self {
            DiagnosticKind::Error => "error",
            DiagnosticKind::ExplorationCap => "exploration_cap",
            DiagnosticKind::Panic => "panic",
            DiagnosticKind::SkippedDependency => "skipped_dependency",
        }
    }
}

/// A non-fatal pipeline diagnostic attached to a `ContractAnalysis`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Diagnostic {
    /// Id of the pass that produced this diagnostic.
    pub pass: String,
    /// Diagnostic category.
    pub kind: DiagnosticKind,
    /// Human-readable description (never contains secrets or local paths).
    pub message: String,
}

impl Diagnostic {
    /// Construct a diagnostic for `pass`.
    pub fn new(pass: impl Into<String>, kind: DiagnosticKind, message: impl Into<String>) -> Self {
        Self {
            pass: pass.into(),
            kind,
            message: message.into(),
        }
    }
}

/// Complete Stage 1+2 static & symbolic reverse-engineering report for a single runtime bytecode.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(try_from = "serde_json::Value")]
pub struct ContractAnalysis {
    /// Serialized schema version ([`ANALYSIS_VERSION`] for freshly produced analyses).
    pub analysis_version: u32,
    /// Engine provenance (`crate_version` + deterministic fingerprint).
    pub engine: EngineStamp,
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
    /// Extension sections written by Stage 3/4 passes, keyed by pass id.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub sections: BTreeMap<String, Section>,
    /// Pass errors, exploration caps, skipped dependencies, and caught panics.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<Diagnostic>,
}

/// Wire shape accepted by `TryFrom<Value>`. Legacy v1 documents have no `analysis_version`,
/// `engine`, `sections`, or `diagnostics` fields.
#[derive(Deserialize)]
struct ContractAnalysisWire {
    codehash: String,
    raw_len: usize,
    exec_len: usize,
    instruction_count: usize,
    block_count: usize,
    valid_jumpdest_count: usize,
    dynamic_jump_block_count: usize,
    metadata: Option<ContractMetadata>,
    proxy: ProxyInfo,
    dispatch: DispatchAnalysis,
    symbolic: SymbolicSummary,
    #[serde(default)]
    engine: Option<EngineStamp>,
    #[serde(default)]
    sections: BTreeMap<String, Section>,
    #[serde(default)]
    diagnostics: Vec<Diagnostic>,
}

fn version_from_value(value: &Value) -> Result<u64, SchemaError> {
    let Some(raw) = value.get("analysis_version") else {
        return Ok(u64::from(LEGACY_ANALYSIS_VERSION));
    };
    let Some(n) = raw.as_u64() else {
        return Err(SchemaError::InvalidVersion(
            "expected a non-negative integer".to_string(),
        ));
    };
    Ok(n)
}

impl TryFrom<Value> for ContractAnalysis {
    type Error = SchemaError;

    fn try_from(value: Value) -> Result<Self, Self::Error> {
        let raw_version = version_from_value(&value)?;
        if raw_version > u64::from(ANALYSIS_VERSION) {
            return Err(SchemaError::TooNew {
                found: raw_version,
                supported: ANALYSIS_VERSION,
            });
        }
        if raw_version == 0 {
            return Err(SchemaError::UnsupportedVersion { found: 0 });
        }
        let found = raw_version as u32;
        let engine_present = value.get("engine").is_some();

        let wire: ContractAnalysisWire = serde_json::from_value(value)?;
        let engine = match (found, wire.engine) {
            (ANALYSIS_VERSION, Some(engine)) => engine,
            // An explicit `engine: null` is tolerated for v2 and re-stamped as current.
            (ANALYSIS_VERSION, None) if engine_present => EngineStamp::current(),
            // A v2 document with no `engine` field is truncated/malformed; refuse to
            // silently re-attribute it to the running engine.
            (ANALYSIS_VERSION, None) => {
                return Err(SchemaError::Json(
                    "missing `engine` field for analysis_version 2".to_string(),
                ));
            }
            // Forward migration v1 -> v2: stamp the current engine; preserve all v1 fields.
            _ => EngineStamp::current(),
        };

        Ok(ContractAnalysis {
            analysis_version: ANALYSIS_VERSION,
            engine,
            codehash: wire.codehash,
            raw_len: wire.raw_len,
            exec_len: wire.exec_len,
            instruction_count: wire.instruction_count,
            block_count: wire.block_count,
            valid_jumpdest_count: wire.valid_jumpdest_count,
            dynamic_jump_block_count: wire.dynamic_jump_block_count,
            metadata: wire.metadata,
            proxy: wire.proxy,
            dispatch: wire.dispatch,
            symbolic: wire.symbolic,
            sections: wire.sections,
            diagnostics: wire.diagnostics,
        })
    }
}

impl ContractAnalysis {
    /// Parse a serialized analysis, migrating older schemas forward in memory.
    ///
    /// Returns [`SchemaError::TooNew`] when the document's `analysis_version` is greater than
    /// [`ANALYSIS_VERSION`].
    pub fn from_json(json: &str) -> Result<Self, SchemaError> {
        let value: Value = serde_json::from_str(json)?;
        Self::try_from(value)
    }

    /// Serialize this analysis to compact JSON.
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }

    /// Build an empty Stage 1 envelope to be populated by the pipeline passes.
    ///
    /// Disassembly, metadata stripping, and CFG construction happen before passes run; their
    /// summary counters and metadata are passed in here.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_base(
        codehash: String,
        raw_len: usize,
        exec_len: usize,
        instruction_count: usize,
        block_count: usize,
        valid_jumpdest_count: usize,
        dynamic_jump_block_count: usize,
        metadata: Option<ContractMetadata>,
    ) -> Self {
        Self {
            analysis_version: ANALYSIS_VERSION,
            engine: EngineStamp::current(),
            codehash,
            raw_len,
            exec_len,
            instruction_count,
            block_count,
            valid_jumpdest_count,
            dynamic_jump_block_count,
            metadata,
            proxy: ProxyInfo {
                kind: ProxyKind::None,
                static_target: None,
                slots_to_probe: Vec::new(),
                has_delegatecall: false,
            },
            dispatch: DispatchAnalysis {
                functions: Vec::new(),
                events: Vec::new(),
                has_fallback_or_receive: false,
                dispatcher_blocks: Vec::new(),
                resolved_dynamic_jump_blocks: 0,
                cfa_states_explored: 0,
            },
            symbolic: SymbolicSummary {
                storage_slots: Vec::new(),
                calldata_offsets: Vec::new(),
                external_call_count: 0,
                staticcall_count: 0,
                delegatecall_count: 0,
                create_count: 0,
                selfdestruct_count: 0,
            },
            sections: BTreeMap::new(),
            diagnostics: Vec::new(),
        }
    }

    /// Convenience: decode a pass section's typed payload if present.
    pub fn section_data<T: DeserializeOwned>(&self, id: &str) -> Result<Option<T>, SchemaError> {
        match self.sections.get(id) {
            Some(section) => Ok(Some(section.decode()?)),
            None => Ok(None),
        }
    }
}

/// Resolve a type from the envelope for callers that only need the metadata header.
pub fn engine_stamp() -> EngineStamp {
    EngineStamp::current()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const FROZEN_V1: &str = include_str!("testdata/analysis_v1.json");

    #[test]
    fn migrates_frozen_v1_sample_to_v2_preserving_all_fields() {
        let original: Value = serde_json::from_str(FROZEN_V1).unwrap();
        let migrated = ContractAnalysis::from_json(FROZEN_V1).expect("v1 sample migrates");
        assert_eq!(migrated.analysis_version, ANALYSIS_VERSION);
        assert_eq!(migrated.engine.crate_version, env!("CARGO_PKG_VERSION"));
        assert_eq!(migrated.engine.fingerprint.len(), 16);
        assert!(
            migrated
                .engine
                .fingerprint
                .chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );
        assert!(migrated.sections.is_empty());
        assert!(migrated.diagnostics.is_empty());

        let migrated_value = serde_json::to_value(&migrated).unwrap();
        for (key, expected) in original.as_object().unwrap() {
            assert_eq!(
                migrated_value.get(key),
                Some(expected),
                "v1 field {key} must be preserved"
            );
        }
        assert_eq!(migrated_value["analysis_version"], json!(ANALYSIS_VERSION));
        assert!(migrated_value.get("engine").is_some());
        // Empty extension fields stay out of the v2 wire shape for base compatibility.
        assert!(migrated_value.get("sections").is_none());
        assert!(migrated_value.get("diagnostics").is_none());
    }

    #[test]
    fn rejects_newer_schema_version() {
        let mut value: Value = serde_json::from_str(FROZEN_V1).unwrap();
        value["analysis_version"] = json!(99);
        let json = serde_json::to_string(&value).unwrap();
        let err = ContractAnalysis::from_json(&json).unwrap_err();
        assert_eq!(
            err,
            SchemaError::TooNew {
                found: 99,
                supported: ANALYSIS_VERSION
            }
        );
        assert!(matches!(err, SchemaError::TooNew { .. }));
    }

    #[test]
    fn rejects_zero_and_malformed_versions() {
        let mut value: Value = serde_json::from_str(FROZEN_V1).unwrap();
        value["analysis_version"] = json!(0);
        let err = ContractAnalysis::from_json(&serde_json::to_string(&value).unwrap()).unwrap_err();
        assert_eq!(err, SchemaError::UnsupportedVersion { found: 0 });

        value["analysis_version"] = json!("two");
        let err = ContractAnalysis::from_json(&serde_json::to_string(&value).unwrap()).unwrap_err();
        assert!(matches!(err, SchemaError::InvalidVersion(_)));

        assert!(matches!(
            ContractAnalysis::from_json("{not json"),
            Err(SchemaError::Json(_))
        ));
    }

    #[test]
    fn rejects_every_non_integer_version_json_type() {
        let original: Value = serde_json::from_str(FROZEN_V1).unwrap();
        for bad in [
            json!(-1),
            json!(-1.0),
            json!(1.5),
            json!("2"),
            json!(true),
            json!(false),
            json!(null),
            json!([2]),
            json!({"version": 2}),
        ] {
            let mut value = original.clone();
            value["analysis_version"] = bad.clone();
            let json = serde_json::to_string(&value).unwrap();
            let err = match ContractAnalysis::from_json(&json) {
                Ok(_) => panic!("expected invalid version for {bad}"),
                Err(err) => err,
            };
            assert!(
                matches!(err, SchemaError::InvalidVersion(_)),
                "expected InvalidVersion for {bad}, got {err:?}"
            );
        }
    }

    #[test]
    fn rejects_newer_versions_even_beyond_u32() {
        let original: Value = serde_json::from_str(FROZEN_V1).unwrap();
        for newer in [3u64, 99, u64::from(u32::MAX) + 1, u64::MAX] {
            let mut value = original.clone();
            value["analysis_version"] = json!(newer);
            let err =
                ContractAnalysis::from_json(&serde_json::to_string(&value).unwrap()).unwrap_err();
            assert_eq!(
                err,
                SchemaError::TooNew {
                    found: newer,
                    supported: ANALYSIS_VERSION
                }
            );
        }
    }

    #[test]
    fn v2_engine_null_deserializes_cleanly_but_missing_engine_is_rejected() {
        let mut value: Value = serde_json::from_str(FROZEN_V1).unwrap();
        value["analysis_version"] = json!(2);
        value["engine"] = Value::Null;
        let json = serde_json::to_string(&value).unwrap();

        let from_json = ContractAnalysis::from_json(&json).expect("v2 engine null must parse");
        assert_eq!(from_json.analysis_version, ANALYSIS_VERSION);
        assert_eq!(from_json.engine, EngineStamp::current());

        let via_serde: ContractAnalysis =
            serde_json::from_str(&json).expect("generic serde also tolerates engine null");
        assert_eq!(via_serde.engine, EngineStamp::current());

        let mut truncated = value;
        truncated.as_object_mut().unwrap().remove("engine");
        let err = ContractAnalysis::from_json(&truncated.to_string()).unwrap_err();
        assert!(matches!(err, SchemaError::Json(_)), "got {err:?}");
    }

    #[test]
    fn explicit_v1_version_migrates_and_empty_extensions_are_omitted() {
        let mut value: Value = serde_json::from_str(FROZEN_V1).unwrap();
        value["analysis_version"] = json!(1);
        let migrated = ContractAnalysis::from_json(&value.to_string()).unwrap();
        assert_eq!(migrated.analysis_version, ANALYSIS_VERSION);
        assert_eq!(migrated.engine, EngineStamp::current());
        assert!(migrated.sections.is_empty());
        assert!(migrated.diagnostics.is_empty());

        let encoded: Value = serde_json::from_str(&migrated.to_json().unwrap()).unwrap();
        assert_eq!(encoded["analysis_version"], json!(2));
        assert!(encoded.get("sections").is_none());
        assert!(encoded.get("diagnostics").is_none());
    }

    #[test]
    fn v2_roundtrip_preserves_sections_and_diagnostics() {
        let mut analysis = ContractAnalysis::from_json(FROZEN_V1).unwrap();
        let payload = json!({"slots": ["0x0"], "ok": true});
        analysis
            .sections
            .insert("example".to_string(), Section::new(3, &payload).unwrap());
        analysis
            .diagnostics
            .push(Diagnostic::new("example", DiagnosticKind::Panic, "boom"));
        let encoded = analysis.to_json().unwrap();
        let decoded = ContractAnalysis::from_json(&encoded).unwrap();
        assert_eq!(decoded.analysis_version, ANALYSIS_VERSION);
        assert_eq!(
            decoded.section_data::<Value>("example").unwrap(),
            Some(payload)
        );
        assert_eq!(decoded.diagnostics.len(), 1);
        assert_eq!(decoded.diagnostics[0].kind, DiagnosticKind::Panic);
        assert_eq!(decoded.diagnostics[0].kind.as_str(), "panic");
    }

    #[test]
    fn generic_serde_deserialization_also_migrates_and_rejects_too_new() {
        let migrated: ContractAnalysis = serde_json::from_str(FROZEN_V1).unwrap();
        assert_eq!(migrated.analysis_version, ANALYSIS_VERSION);

        let mut value: Value = serde_json::from_str(FROZEN_V1).unwrap();
        value["analysis_version"] = json!(99);
        let err = serde_json::from_str::<ContractAnalysis>(&value.to_string()).unwrap_err();
        assert!(err.to_string().contains("newer than supported"));
    }
}
