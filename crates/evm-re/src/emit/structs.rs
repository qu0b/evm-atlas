//! Struct synthesis for tuple types.
//!
//! Solidity has no inline tuple syntax in declarations, but a struct with the same members has the
//! same canonical ABI encoding, so `f((address,uint256)[])` and `f(Struct_0[])` share a selector.

use super::types::{AbiType, TypeBase, canonical_list};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

pub(crate) struct StructRegistry<'a> {
    /// Contract-level identifiers that struct names must not shadow.
    taken: &'a BTreeSet<String>,
    /// Canonical component list -> struct name.
    names: BTreeMap<String, String>,
    decls: Vec<String>,
    next_id: usize,
}

impl<'a> StructRegistry<'a> {
    pub(crate) fn new(taken: &'a BTreeSet<String>) -> Self {
        Self {
            taken,
            names: BTreeMap::new(),
            decls: Vec::new(),
            next_id: 0,
        }
    }

    /// Solidity spelling of `ty`, declaring structs for any tuples it contains.
    pub(crate) fn render(&mut self, ty: &AbiType) -> String {
        let base = match &ty.base {
            TypeBase::Elementary(name) => name.clone(),
            TypeBase::Tuple(components) => self.struct_name(components),
        };
        base + &ty.dims_suffix()
    }

    pub(crate) fn render_list(&mut self, types: &[AbiType]) -> String {
        let parts: Vec<String> = types.iter().map(|ty| self.render(ty)).collect();
        parts.join(",")
    }

    fn struct_name(&mut self, components: &[AbiType]) -> String {
        let key = canonical_list(components);
        if let Some(name) = self.names.get(&key) {
            return name.clone();
        }
        // Members first, so nested structs are declared before the structs that use them.
        let members: String = components
            .iter()
            .enumerate()
            .map(|(idx, ty)| format!(" {} field{idx};", self.render(ty)))
            .collect();
        let name = loop {
            let candidate = format!("Struct_{}", self.next_id);
            self.next_id += 1;
            if !self.taken.contains(&candidate) {
                break candidate;
            }
        };
        self.decls.push(format!("struct {name} {{{members} }}"));
        self.names.insert(key, name.clone());
        name
    }

    pub(crate) fn write(&self, out: &mut String) {
        if self.decls.is_empty() {
            return;
        }
        let _ = writeln!(
            out,
            "    // --- Structs Synthesized From ABI Tuples (names are not recovered) ---"
        );
        for decl in &self.decls {
            let _ = writeln!(out, "    {decl}");
        }
        let _ = writeln!(out);
    }
}
