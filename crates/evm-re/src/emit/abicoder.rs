//! Parameter decoding plan that keeps wide signatures compilable.
//!
//! solc's legacy code generator keeps every decoded parameter on the stack, so a signature that is
//! valid ABI can still fail with "Stack too deep". The limits below are the same across solc
//! 0.8.0-0.8.39 and do not depend on the function body, which is empty in a skeleton.
//!
//! With the optimizer, a decoder that is called once stands in the place of the call, and less fits if it writes to
//! memory. For a list of lists, texts, or structs, solc refuses more than 6 to 9 parameters then, so no such list
//! moves to memory. For one text or one list of words, some releases up to 0.8.20 refuse more than 10. Nothing is
//! done about that, because only the other pipeline would help, and that needs the optimizer there.

use super::types::AbiType;

/// Most parameter stack slots the default ABI coder v2 decoder can handle.
const V2_MAX_SLOTS: usize = 11;
/// Most parameter stack slots the ABI coder v1 decoder can handle.
const V1_MAX_SLOTS: usize = 16;

/// Most parameter and return slots together, for either coder.
const MAX_SLOTS: usize = 16;
/// Most values the encoder of ABI coder v2 returns, and most that v1 returns whatever their types.
const V2_MAX_RETURNS: usize = 12;
const V1_MAX_RETURNS: usize = 7;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AbiCoder {
    V2,
    /// `pragma abicoder v1`: what solc used by default before 0.8, with a shallower decoder.
    V1,
    /// Only `solc --via-ir`, which can move stack slots to memory, compiles this contract.
    ViaIr,
}

impl AbiCoder {
    /// Pick the coder for a contract. `functions` are its external parameter lists and `others` its
    /// event and error parameter lists, which the coder must support but never decodes.
    pub(crate) fn select(functions: &[&[AbiType]], others: &[&[AbiType]]) -> Self {
        let widest = functions.iter().map(|params| params.len()).max();
        let widest = widest.unwrap_or(0);
        let v2_fits = |params: &&[AbiType]| {
            let nested = |ty: &&AbiType| ty.is_calldata_slice() && !ty.is_flat_slice();
            params.len() + params.iter().filter(nested).count() <= V2_MAX_SLOTS
        };
        let v1_supports_all = || {
            let mut types = functions.iter().chain(others).flat_map(|params| *params);
            types.all(AbiType::abicoder_v1_supports)
        };
        if functions.iter().all(v2_fits) {
            Self::V2
        } else if widest <= V1_MAX_SLOTS && v1_supports_all() {
            Self::V1
        } else {
            Self::ViaIr
        }
    }

    /// Data location suffix for each parameter. Reference types stay in `calldata` unless the
    /// signature is too wide; then calldata slices (two slots) move to `memory` (one slot), for V2 only
    /// the flat ones, which is enough by [`Self::select`]. The location is not part of the ABI, so the
    /// selector is unaffected.
    pub(crate) fn data_locations(self, params: &[AbiType]) -> Vec<&'static str> {
        let budget = match self {
            Self::V2 => V2_MAX_SLOTS,
            Self::V1 => V1_MAX_SLOTS,
            Self::ViaIr => usize::MAX,
        };
        let slices = params.iter().filter(|ty| ty.is_calldata_slice()).count();
        let mut excess = (params.len() + slices).saturating_sub(budget);
        params
            .iter()
            .map(|ty| {
                let can_move = match self {
                    Self::V2 => ty.is_flat_slice(),
                    Self::V1 | Self::ViaIr => ty.is_calldata_slice(),
                };
                if excess > 0 && can_move {
                    excess -= 1;
                    " memory"
                } else if ty.is_reference() {
                    " calldata"
                } else {
                    ""
                }
            })
            .collect()
    }

    /// The return types to declare so that the function compiles, or `None` if no declaration does.
    ///
    /// A struct of static members is encoded like its members, but takes one slot. A function that
    /// returns more values than solc can handle must have been declared with one, or with an array.
    pub(crate) fn declarable_returns(
        self,
        params: &[AbiType],
        returns: Vec<AbiType>,
    ) -> Option<Vec<AbiType>> {
        let locations = self.data_locations(params);
        let slices = (params.iter().zip(locations))
            .filter(|(ty, location)| ty.is_calldata_slice() && *location == " calldata")
            .count();
        let left = MAX_SLOTS.saturating_sub(params.len() + slices);
        match self {
            Self::ViaIr => Some(returns),
            Self::V1 => (returns.len() <= left.min(V1_MAX_RETURNS)).then_some(returns),
            Self::V2 if returns.len() <= left.min(V2_MAX_RETURNS) => Some(returns),
            Self::V2 => {
                let is_static = returns.iter().all(|ty| !ty.is_reference());
                (is_static && left > 0).then(|| vec![AbiType::tuple(returns)])
            }
        }
    }
}
