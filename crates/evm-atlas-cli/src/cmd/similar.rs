//! Shows an author which sources there are already for the functions of a contract without one.

use crate::util::{load_bytecode_arg, print, print_err, printable};
use anyhow::{Context, Result};
use evm_store::AtlasStore;
use evm_store::similar::{SimilarContract, SimilarContracts, SimilarSearch};
use rayon::prelude::*;
use std::path::PathBuf;

#[derive(clap::Args)]
#[command(group(clap::ArgGroup::new("contract").required(true).args(["address", "codehash", "bytecode"])))]
pub struct Args {
    /// Address of the contract in --db
    #[arg(long)]
    pub address: Option<String>,
    /// Keccak-256 of its runtime bytecode in --db
    #[arg(long)]
    pub codehash: Option<String>,
    /// Runtime bytecode as hex, for a contract that is not in --db: the bytecode itself, `@FILE`, or `-`
    #[arg(long)]
    pub bytecode: Option<String>,
    /// The catalog with the contracts that have a source
    #[arg(long, default_value = "data/atlas.db")]
    pub db: PathBuf,
    /// List at most this many contracts
    #[arg(long, default_value_t = 5)]
    pub limit: usize,
    /// Print the result as JSON
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

/// How many contracts to read at once.
const BATCH: usize = 1024;

pub fn run(args: Args) -> Result<()> {
    let store = AtlasStore::open_existing(&args.db)?;
    let runtime = if let Some(bytecode) = &args.bytecode {
        load_bytecode_arg(bytecode)?
    } else {
        let (key, stored) = match (&args.address, &args.codehash) {
            (Some(address), _) => (address, store.bytecode_by_address(address)?),
            (None, codehash) => {
                let codehash = codehash.as_ref().context("no contract given")?;
                (codehash, store.bytecode_by_codehash(codehash)?)
            }
        };
        let db = args.db.display();
        stored.with_context(|| {
            format!("{db} has no bytecode for {key}; add it with `evm-atlas fetch`")
        })?
    };

    let codehash = evm_re::keccak256_hex(&runtime);
    let mut search = SimilarSearch::new(&runtime);
    let (mut after, mut searched) = (String::new(), 0);
    loop {
        let batch = store.known_codes(&after, BATCH)?;
        let Some(last) = batch.last() else {
            break;
        };
        after.clone_from(&last.codehash);
        let shared: Vec<_> = batch
            .par_iter()
            .map(|code| search.compare(&code.functions()))
            .collect();
        for (code, shared) in batch.into_iter().zip(shared) {
            if code.codehash == codehash {
                print_err("note: the catalog has a source for this contract itself");
                continue;
            }
            searched += 1;
            if let Some(shared) = shared {
                search.add(code.codehash, shared);
            }
        }
    }
    let mut result = search.best(args.limit);
    for similar in &mut result.contracts {
        if let Some(contract) = store.known_contract(&similar.contract.codehash)? {
            similar.contract = contract;
        }
    }
    if args.json {
        return print(&format!("{}\n", serde_json::to_string_pretty(&result)?));
    }
    print(&printable(&describe(&result, searched)))
}

fn describe(result: &SimilarContracts, searched: usize) -> String {
    let count = |n: usize, what: &str| format!("{n} {what}{}", if n == 1 { "" } else { "s" });
    let functions = count(result.functions, "function");
    let mut out = format!(
        "{functions} with {}, compared with {} that have a source\n",
        count(result.instructions, "instruction"),
        count(searched, "contract")
    );
    for (i, similar) in result.contracts.iter().enumerate() {
        let SimilarContract {
            contract,
            same_functions,
            same_but_for_numbers,
            other_functions,
            known_instructions,
        } = similar;
        let field = |field: &Option<String>| field.clone().unwrap_or_else(|| "?".into());
        // Rounded down, so that 100 % means all.
        let percent = known_instructions * 100 / result.instructions.max(1);
        let shared = count(
            same_functions.len() + same_but_for_numbers.len(),
            "function",
        );
        out += &format!(
            "{} {} ({} {})\n  codehash {}\n  {} {shared}, {percent} % of the code{}; {} of its own\n",
            field(&contract.address),
            field(&contract.contract_name),
            field(&contract.compiler),
            field(&contract.compiler_version),
            contract.codehash,
            if i == 0 { "has" } else { "adds" },
            if i == 0 { "" } else { " with those above" },
            count(*other_functions, "function"),
        );
        for (what, functions) in [
            ("same instructions", same_functions),
            ("same but for numbers", same_but_for_numbers),
        ] {
            if !functions.is_empty() {
                out += &format!("  {what}: {}\n", functions.join(" "));
            }
        }
    }
    let listed = |similar: &SimilarContract| {
        similar.same_functions.len() + similar.same_but_for_numbers.len()
    };
    let listed: usize = result.contracts.iter().map(listed).sum();
    let more = result.functions - result.unknown_functions.len() - listed;
    if more > 0 {
        let more = count(more, "more function");
        out += &format!("{more} in other contracts with a source, see --limit\n");
    }
    if !result.unknown_functions.is_empty() {
        let unknown = result.unknown_functions.join(" ");
        out += &format!("in no contract with a source: {unknown}\n");
    }
    if result.is_cut_off {
        out += "This is not all: there was too much code to read\n";
    }
    if !result.contracts.is_empty() {
        out += "Start with the source of the first one, if its license allows it. `evm-atlas new-submission` \
                shows what is still different.\n";
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use evm_store::similar::KnownContract;

    #[test]
    fn a_text_names_the_first_contract_and_what_the_others_add() {
        let names = |names: &str| names.split_whitespace().map(String::from).collect();
        let result = SimilarContracts {
            functions: 6,
            instructions: 200,
            contracts: vec![
                SimilarContract {
                    contract: KnownContract {
                        codehash: "0xaa".into(),
                        address: Some("0x01".into()),
                        contract_name: Some("Token".into()),
                        compiler: Some("solc".into()),
                        compiler_version: Some("0.8.28".into()),
                    },
                    same_functions: names("0x11111111 0x22222222"),
                    same_but_for_numbers: Vec::new(),
                    other_functions: 1,
                    known_instructions: 151,
                },
                SimilarContract {
                    contract: KnownContract {
                        codehash: "0xbb".into(),
                        ..KnownContract::default()
                    },
                    same_functions: Vec::new(),
                    same_but_for_numbers: names("0x33333333"),
                    other_functions: 0,
                    known_instructions: 199,
                },
            ],
            unknown_functions: names("0x44444444"),
            is_cut_off: false,
        };
        assert_eq!(
            describe(&result, 7),
            "6 functions with 200 instructions, compared with 7 contracts that have a source\n\
             0x01 Token (solc 0.8.28)\n  codehash 0xaa\n  \
             has 2 functions, 75 % of the code; 1 function of its own\n  \
             same instructions: 0x11111111 0x22222222\n\
             ? ? (? ?)\n  codehash 0xbb\n  \
             adds 1 function, 99 % of the code with those above; 0 functions of its own\n  \
             same but for numbers: 0x33333333\n\
             2 more functions in other contracts with a source, see --limit\n\
             in no contract with a source: 0x44444444\n\
             Start with the source of the first one, if its license allows it. `evm-atlas new-submission` \
             shows what is still different.\n"
        );
    }
}
