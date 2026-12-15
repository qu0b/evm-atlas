//! TOML fixture format and checks. See `tests/README.md` for the format.

use super::asm::assemble;
use evm_re::{ContractAnalysis, analyze_bytecode, decode_hex_bytecode};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fixture {
    /// Must equal the file's path under `tests/fixtures/`, without `.toml`.
    pub id: String,
    pub description: String,
    pub hex: Option<String>,
    pub asm: Option<String>,
    pub expect: Expect,
    #[serde(default)]
    pub known_gaps: Vec<KnownGap>,
}

/// A known engine miss: its `expect` must currently fail (strict xfail).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KnownGap {
    pub reason: String,
    pub expect: Expect,
}

/// Partial assertions on `ContractAnalysis`; only the keys present are checked.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Expect {
    /// Exact set of recovered selectors.
    pub selectors: Option<Vec<String>>,
    /// Each listed function must be recovered and match the fields given.
    pub functions: Option<Vec<FunctionExpect>>,
    /// Exact set of recovered event topic0 hashes.
    pub events: Option<Vec<String>>,
    pub has_fallback_or_receive: Option<bool>,
    /// `ProxyKind` in its serialized snake_case form, e.g. `eip1167_minimal_proxy`.
    pub proxy_kind: Option<String>,
    /// `null` is not expressible in TOML; use `""` to assert no static target.
    pub proxy_static_target: Option<String>,
    pub has_delegatecall: Option<bool>,
    /// Whether a compiler metadata tail was found.
    pub has_metadata: Option<bool>,
    pub compiler: Option<String>,
    pub compiler_version: Option<String>,
    pub exec_len: Option<usize>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FunctionExpect {
    pub selector: String,
    pub mutability: Option<String>,
    pub nonpayable_guard: Option<bool>,
}

impl Expect {
    fn is_empty(&self) -> bool {
        // Exhaustive on purpose: adding a key fails to compile until it is counted here.
        let Expect {
            selectors,
            functions,
            events,
            has_fallback_or_receive,
            proxy_kind,
            proxy_static_target,
            has_delegatecall,
            has_metadata,
            compiler,
            compiler_version,
            exec_len,
        } = self;
        selectors.is_none()
            && functions.as_ref().is_none_or(Vec::is_empty)
            && events.is_none()
            && has_fallback_or_receive.is_none()
            && proxy_kind.is_none()
            && proxy_static_target.is_none()
            && has_delegatecall.is_none()
            && has_metadata.is_none()
            && compiler.is_none()
            && compiler_version.is_none()
            && exec_len.is_none()
    }

    /// Returns one line per failed assertion, each naming the expected and actual values.
    pub fn mismatches(&self, a: &ContractAnalysis) -> Vec<String> {
        let mut out = Vec::new();
        let mut cmp = |key: &str, want: String, got: String| {
            if want != got {
                out.push(format!("{key}: expected {want}, got {got}"));
            }
        };
        let d = &a.dispatch;
        if let Some(want) = &self.selectors {
            let got = sorted(d.functions.iter().map(|f| f.selector.clone()));
            cmp("selectors", fmt(&sorted(want.iter().cloned())), fmt(&got));
        }
        if let Some(want) = &self.events {
            let got = sorted(d.events.iter().map(|e| e.topic0.clone()));
            cmp("events", fmt(&sorted(want.iter().cloned())), fmt(&got));
        }
        if let Some(want) = self.has_fallback_or_receive {
            cmp(
                "has_fallback_or_receive",
                fmt(&want),
                fmt(&d.has_fallback_or_receive),
            );
        }
        for f in self.functions.iter().flatten() {
            let key = format!("functions[{}]", f.selector);
            let Some(got) = d
                .functions
                .iter()
                .find(|g| g.selector.eq_ignore_ascii_case(&f.selector))
            else {
                cmp(&key, "recovered".into(), "missing".into());
                continue;
            };
            if let Some(want) = &f.mutability {
                cmp(
                    &format!("{key}.mutability"),
                    fmt(want),
                    fmt(&snake(&got.mutability)),
                );
            }
            if let Some(want) = f.nonpayable_guard {
                let got = got.has_nonpayable_guard;
                cmp(&format!("{key}.nonpayable_guard"), fmt(&want), fmt(&got));
            }
        }
        let p = &a.proxy;
        if let Some(want) = &self.proxy_kind {
            cmp("proxy_kind", fmt(want), fmt(&snake(&p.kind)));
        }
        if let Some(want) = &self.proxy_static_target {
            let got = p.static_target.clone().unwrap_or_default();
            cmp("proxy_static_target", fmt(want), fmt(&got));
        }
        if let Some(want) = self.has_delegatecall {
            cmp("has_delegatecall", fmt(&want), fmt(&p.has_delegatecall));
        }
        let m = a.metadata.as_ref();
        if let Some(want) = self.has_metadata {
            cmp("has_metadata", fmt(&want), fmt(&m.is_some()));
        }
        if let Some(want) = &self.compiler {
            cmp(
                "compiler",
                fmt(&Some(want)),
                fmt(&m.and_then(|m| m.compiler.as_ref())),
            );
        }
        if let Some(want) = &self.compiler_version {
            let got = m.and_then(|m| m.compiler_version.as_ref());
            cmp("compiler_version", fmt(&Some(want)), fmt(&got));
        }
        if let Some(want) = self.exec_len {
            cmp("exec_len", fmt(&want), fmt(&a.exec_len));
        }
        out
    }
}

fn fmt(v: &impl std::fmt::Debug) -> String {
    format!("{v:?}")
}

/// The serialized (snake_case / lowercase) name of a unit enum variant.
fn snake(v: &impl serde::Serialize) -> String {
    match serde_json::to_value(v) {
        Ok(serde_json::Value::String(s)) => s,
        other => format!("{other:?}"),
    }
}

fn sorted(items: impl Iterator<Item = String>) -> Vec<String> {
    let mut v: Vec<String> = items.map(|s| s.to_ascii_lowercase()).collect();
    v.sort();
    v
}

/// Parse, validate, and check one fixture. `id` is its path under `tests/fixtures/` without
/// `.toml`. Returns every failure as one message.
pub fn run(id: &str, text: &str) -> Result<(), String> {
    let fx: Fixture = toml::from_str(text).map_err(|e| format!("{id}.toml: {e}"))?;
    if fx.id != id {
        return Err(format!(
            "id `{}` does not match its path; set id = \"{id}\"",
            fx.id
        ));
    }
    if fx.description.trim().is_empty() {
        return Err("description is empty".into());
    }
    if fx.expect.is_empty() {
        return Err("[expect] asserts nothing".into());
    }
    let bytes = match (&fx.hex, &fx.asm) {
        (Some(h), None) => decode_hex_bytecode(h).map_err(|e| format!("hex: {e}"))?,
        (None, Some(src)) => assemble(src)?,
        _ => return Err("set exactly one of `hex` or `asm`".into()),
    };
    let (analysis, _, _) = analyze_bytecode(&bytes);

    let mut failures = fx.expect.mismatches(&analysis);
    for gap in &fx.known_gaps {
        if gap.expect.is_empty() {
            failures.push(format!("known gap `{}` asserts nothing", gap.reason));
        } else if gap.expect.mismatches(&analysis).is_empty() {
            failures.push(format!(
                "known gap `{}` now passes: move its assertions into [expect] and delete the \
                 [[known_gaps]] entry",
                gap.reason
            ));
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures.join("\n"))
    }
}
