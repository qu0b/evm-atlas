//! Compares staged references with the promoter's own catalog.
//!
//! The form of a reference does not show whether it is true. A false one can name any contract as
//! verified, or give an address other code from a block that no honest row will ever reach.

use crate::AtlasStore;
use crate::segment::{Address, Codehash, NO_ADDRESS, Row};
use anyhow::{Result, bail, ensure};
use rusqlite::OptionalExtension;

impl AtlasStore {
    /// Fail unless the catalog has what `row` says about a contract. Where the row found the
    /// bytecode, and which of Sourcify's two kinds of match it states, is not compared.
    ///
    /// A `rusqlite::Error` in the result means that the catalog could not be asked.
    pub(super) fn confirm(&self, row: &Row) -> Result<()> {
        match row {
            Row::Indexed {
                chain_id,
                address,
                codehash,
                block_number,
                ..
            } => self.confirm_code(*chain_id, address, codehash, *block_number),
            Row::Sourcify {
                chain_id,
                address,
                codehash,
            } => {
                let codehash_text = to_hex(codehash);
                let verified = self
                    .conn
                    .prepare_cached(
                        "SELECT 1 FROM verified_ground_truth \
                         WHERE codehash = ?1 AND source_provider GLOB 'sourcify*'",
                    )?
                    .exists([&codehash_text])?;
                ensure!(
                    verified,
                    "the catalog has no Sourcify match for {codehash_text}"
                );
                if *address == NO_ADDRESS {
                    return Ok(());
                }
                self.confirm_code(*chain_id, address, codehash, None)
            }
            Row::Submission { .. } => bail!("a catalog cannot confirm a submission"),
        }
    }

    /// The newest row about an address decides its code, so a block after the one in the catalog is
    /// a claim that the catalog cannot confirm. An earlier one can never replace what it knows.
    fn confirm_code(
        &self,
        chain_id: u64,
        address: &Address,
        codehash: &Codehash,
        block: Option<u64>,
    ) -> Result<()> {
        let address = to_hex(address);
        let known: Option<(i64, String, Option<i64>)> = self
            .conn
            .prepare_cached(
                "SELECT chain_id, codehash, block_number FROM addresses WHERE address = ?1",
            )?
            .query_row([&address], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .optional()?;
        let Some((_, known_codehash, known_block)) =
            known.filter(|(chain, ..)| u64::try_from(*chain) == Ok(chain_id))
        else {
            bail!("the catalog does not know {address} on chain {chain_id}");
        };
        ensure!(
            known_codehash == to_hex(codehash),
            "the catalog has other code at {address}"
        );
        ensure!(
            block <= known_block.and_then(|b| u64::try_from(b).ok()),
            "the catalog does not know {address} at a block as late as the stated one"
        );
        Ok(())
    }
}

fn to_hex(bytes: &[u8]) -> String {
    format!("0x{}", hex::encode(bytes))
}

#[cfg(test)]
#[path = "confirm_tests.rs"]
mod tests;
