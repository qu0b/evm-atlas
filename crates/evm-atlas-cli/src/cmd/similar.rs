//! Shows an author which sources there are already for the functions of a contract without one.

use crate::util::{load_bytecode_arg, print, print_err, printable};
use anyhow::{Context, Result};
use evm_store::AtlasStore;
use evm_store::same_code::{SameCode, SourceOfMany};
use evm_store::similar::{KnownContract, SimilarContract, SimilarContracts, SimilarSearch};
use rayon::prelude::*;
use std::path::PathBuf;

#[derive(clap::Args)]
#[command(group(clap::ArgGroup::new("contract").required(true).args(["address", "codehash", "bytecode", "all"])))]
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
    /// Instead of one contract, look at all of --db without a source, and list those with the same code as
    /// one that has a source, but for immutables and metadata
    #[arg(long, default_value_t = false)]
    pub all: bool,
    /// The catalog with the contracts that have a source
    #[arg(long, default_value = "data/atlas.db")]
    pub db: PathBuf,
    /// List at most this many contracts with a source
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
    if args.all {
        let same = store.same_code(args.limit)?;
        if args.json {
            return print(&format!("{}\n", serde_json::to_string_pretty(&same)?));
        }
        return print(&printable(&describe_all(&same)));
    }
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
            .map(|code| (search.compare(&code.functions()), search.is_same_code(code)))
            .collect();
        for (code, (shared, is_same_code)) in batch.into_iter().zip(shared) {
            if code.codehash == codehash {
                print_err("note: the catalog has a source for this contract itself");
                continue;
            }
            searched += 1;
            if is_same_code {
                search.add_same_code(code.codehash.clone());
            }
            if let Some(shared) = shared {
                search.add(code.codehash, shared);
            }
        }
    }
    let mut result = search.best(args.limit);
    let listed = result
        .contracts
        .iter_mut()
        .map(|similar| &mut similar.contract);
    for contract in listed.chain(&mut result.same_code) {
        if let Some(known) = store.known_contract(&contract.codehash)? {
            *contract = known;
        }
    }
    if args.json {
        return print(&format!("{}\n", serde_json::to_string_pretty(&result)?));
    }
    print(&printable(&describe(&result, searched)))
}

fn count(n: usize, what: &str) -> String {
    format!("{n} {what}{}", if n == 1 { "" } else { "s" })
}

/// Address, name, and compiler of a contract with a source.
fn name(contract: &KnownContract) -> String {
    let field = |field: &Option<String>| field.clone().unwrap_or_else(|| "?".into());
    format!(
        "{} {} ({} {})",
        field(&contract.address),
        field(&contract.contract_name),
        field(&contract.compiler),
        field(&contract.compiler_version)
    )
}

fn describe_all(same: &SameCode) -> String {
    let mut out = format!(
        "{} without a source, and {} of them the code of one that has a source, but for immutables and metadata\n",
        count(same.without_source, "contract"),
        same.have_one
    );
    for SourceOfMany { known, contracts } in &same.sources {
        out += &format!(
            "{}\n  codehash {}\n  has the code of {} without a source, such as {}\n",
            name(known),
            known.codehash,
            count(contracts.len(), "contract"),
            contracts.first().map_or("", |contract| &contract.codehash)
        );
        // Another release writes the same code with other metadata.
        let release = known.compiler_version.as_deref().unwrap_or_default();
        let release = release.split('+').next();
        let others = contracts.iter().filter(|contract| {
            let named = contract.compiler_version.as_deref();
            named.is_some() && named != release
        });
        let others = others.count();
        if others > 0 {
            out += &format!(
                "  {others} of these from another release of the compiler, which --json names\n"
            );
        }
    }
    if same.more_sources > 0 {
        let more = count(same.more_sources, "more contract");
        out += &format!("{more} with a source, see --limit\n");
    }
    if same.have_one > 0 {
        out += "--json lists all of them. With the source of a contract above, if its license allows it, \
                `evm-atlas new-submission` checks one of them and writes its submission, and \
                `verify-submission --siblings-out` those of the others.\n";
    }
    out
}

fn describe(result: &SimilarContracts, searched: usize) -> String {
    let functions = count(result.functions, "function");
    let mut out = format!(
        "{functions} with {}, compared with {} that have a source\n",
        count(result.instructions, "instruction"),
        count(searched, "contract")
    );
    if let Some(contract) = &result.same_code {
        out += &format!(
            "the same code, but for immutables and metadata, has {}\n  codehash {}\n",
            name(contract),
            contract.codehash
        );
    }
    for (i, similar) in result.contracts.iter().enumerate() {
        let SimilarContract {
            contract,
            same_functions,
            same_but_for_numbers,
            other_functions,
            known_instructions,
        } = similar;
        // Rounded down, so that 100 % means all.
        let percent = known_instructions * 100 / result.instructions.max(1);
        let shared = count(
            same_functions.len() + same_but_for_numbers.len(),
            "function",
        );
        out += &format!(
            "{}\n  codehash {}\n  {} {shared}, {percent} % of the code{}; {} of its own\n",
            name(contract),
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
    if result.same_code.is_some() {
        out += "The source of the contract with the same code most likely is the source of this one as well. \
                `evm-atlas new-submission` checks that";
        if let Some(version) = &result.compiler_version {
            // Not always the release that the source was verified with.
            out += &format!(". The metadata says --compiler-version {version}");
        }
        out += ".\n";
    } else if !result.contracts.is_empty() {
        out += "Start with the source of the first one, if its license allows it. `evm-atlas new-submission` \
                shows what is still different.\n";
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use evm_store::same_code::ContractWithoutSource;
    use evm_store::similar::KnownContract;

    #[test]
    fn a_text_names_the_first_contract_and_what_the_others_add() {
        let names = |names: &str| names.split_whitespace().map(String::from).collect();
        let result = SimilarContracts {
            functions: 6,
            instructions: 200,
            same_code: None,
            compiler_version: None,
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

    #[test]
    fn a_text_starts_with_the_contract_that_has_the_same_code() {
        let known = KnownContract {
            codehash: "0xaa".into(),
            address: Some("0x01".into()),
            contract_name: Some("Pool".into()),
            compiler: Some("solc".into()),
            compiler_version: Some("0.7.6".into()),
        };
        let result = SimilarContracts {
            functions: 1,
            instructions: 9,
            same_code: Some(known),
            compiler_version: Some("0.7.5".into()),
            ..SimilarContracts::default()
        };
        assert_eq!(
            describe(&result, 1),
            "1 function with 9 instructions, compared with 1 contract that have a source\n\
             the same code, but for immutables and metadata, has 0x01 Pool (solc 0.7.6)\n  codehash 0xaa\n\
             1 more function in other contracts with a source, see --limit\n\
             The source of the contract with the same code most likely is the source of this one as well. \
             `evm-atlas new-submission` checks that. The metadata says --compiler-version 0.7.5.\n"
        );
    }

    #[test]
    fn a_text_about_a_catalog_names_the_sources_and_counts_other_releases() {
        let contract = |codehash: &str, version: Option<&str>| ContractWithoutSource {
            codehash: codehash.into(),
            address: None,
            compiler_version: version.map(String::from),
        };
        let known = KnownContract {
            codehash: "0xaa".into(),
            compiler: Some("solc".into()),
            compiler_version: Some("0.8.28+commit.7893614a".into()),
            ..KnownContract::default()
        };
        let mut same = SameCode {
            without_source: 9,
            have_one: 4,
            sources: vec![SourceOfMany {
                known,
                contracts: vec![contract("0x01", Some("0.8.28")), contract("0x02", None)],
            }],
            more_sources: 1,
        };
        let text = |releases: &str| {
            format!(
                "9 contracts without a source, and 4 of them the code of one that has a source, but for \
                 immutables and metadata\n? ? (solc 0.8.28+commit.7893614a)\n  codehash 0xaa\n  \
                 has the code of 2 contracts without a source, such as 0x01\n{releases}\
                 1 more contract with a source, see --limit\n--json lists all of them. With the source of a \
                 contract above, if its license allows it, `evm-atlas new-submission` checks one of them and writes its submission, and \
                 `verify-submission --siblings-out` those of the others.\n"
            )
        };
        assert_eq!(describe_all(&same), text(""));
        same.sources[0].contracts[1] = contract("0x02", Some("0.8.29"));
        let other = "  1 of these from another release of the compiler, which --json names\n";
        assert_eq!(describe_all(&same), text(other));
    }
}
