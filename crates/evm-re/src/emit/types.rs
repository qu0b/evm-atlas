//! ABI type tree shared by every declaration the emitter renders.

/// Largest statically encoded type solc accepts in calldata or memory (`2**32 - 1` bytes), in words.
const MAX_STATIC_WORDS: u64 = u32::MAX as u64 / 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TypeBase {
    /// Canonical elementary type (`uint256`, `address`, `bytes`, ...).
    Elementary(String),
    Tuple(Vec<AbiType>),
}

/// An ABI type: a base plus array dimensions, innermost first (`None` is a dynamic `[]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AbiType {
    pub(crate) base: TypeBase,
    pub(crate) dims: Vec<Option<u64>>,
}

impl AbiType {
    pub(crate) fn tuple(members: Vec<AbiType>) -> Self {
        Self {
            base: TypeBase::Tuple(members),
            dims: Vec::new(),
        }
    }

    /// An elementary type or a dynamic array of one, as [`super::return_types`] names them.
    pub(crate) fn from_return(name: &str) -> Self {
        let (base, dims) = match name.strip_suffix("[]") {
            Some(base) => (base, vec![None]),
            None => (name, Vec::new()),
        };
        Self {
            base: TypeBase::Elementary(base.to_string()),
            dims,
        }
    }

    /// Canonical ABI spelling, with tuples as `(a,b)`.
    pub(crate) fn canonical(&self) -> String {
        let base = match &self.base {
            TypeBase::Elementary(name) => name.clone(),
            TypeBase::Tuple(components) => format!("({})", canonical_list(components)),
        };
        base + &self.dims_suffix()
    }

    pub(crate) fn dims_suffix(&self) -> String {
        self.dims
            .iter()
            .map(|dim| dim.map_or("[]".to_string(), |n| format!("[{n}]")))
            .collect()
    }

    fn is_bytes_or_string(&self) -> bool {
        matches!(&self.base, TypeBase::Elementary(name) if name == "bytes" || name == "string")
    }

    /// Reference types need a data location in function parameters.
    pub(crate) fn is_reference(&self) -> bool {
        !self.dims.is_empty()
            || self.is_bytes_or_string()
            || matches!(self.base, TypeBase::Tuple(_))
    }

    /// A `calldata` value of this type is an (offset, length) pair instead of one stack slot.
    pub(crate) fn is_calldata_slice(&self) -> bool {
        match self.dims.last() {
            Some(outermost) => outermost.is_none(),
            None => self.is_bytes_or_string(),
        }
    }

    /// Whether this is a text, or a list whose elements are single words.
    pub(crate) fn is_flat_slice(&self) -> bool {
        match self.dims.as_slice() {
            [] => self.is_bytes_or_string(),
            [None] => matches!(self.base, TypeBase::Elementary(_)) && !self.is_bytes_or_string(),
            _ => false,
        }
    }

    /// Whether solc's ABI coder v1 can decode this type: no structs, and no arrays whose elements
    /// are themselves dynamically encoded.
    pub(crate) fn abicoder_v1_supports(&self) -> bool {
        let Some((_, inner)) = self.dims.split_last() else {
            return matches!(self.base, TypeBase::Elementary(_));
        };
        matches!(self.base, TypeBase::Elementary(_))
            && !self.is_bytes_or_string()
            && inner.iter().all(Option::is_some)
    }

    /// Whether every statically sized part stays below solc's type-size limit.
    pub(crate) fn fits_solc_size_limit(&self) -> bool {
        self.static_words().is_some()
    }

    /// Head size in words, or `None` once any nested part exceeds [`MAX_STATIC_WORDS`].
    fn static_words(&self) -> Option<u64> {
        let mut words = match &self.base {
            TypeBase::Elementary(_) => 1,
            TypeBase::Tuple(components) => components
                .iter()
                .try_fold(0u64, |sum, c| sum.checked_add(c.static_words()?))?,
        };
        for dim in &self.dims {
            words = match dim {
                Some(n) => words.checked_mul(*n)?,
                None => 1,
            };
            if words > MAX_STATIC_WORDS {
                return None;
            }
        }
        (words <= MAX_STATIC_WORDS).then_some(words)
    }
}

pub(crate) fn canonical_list(types: &[AbiType]) -> String {
    let parts: Vec<String> = types.iter().map(AbiType::canonical).collect();
    parts.join(",")
}
