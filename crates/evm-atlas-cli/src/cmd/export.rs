use crate::api::v1::{self, ErrorCode, ExitCode, Record, Stream};
use crate::cmd::{Format, fail};
use crate::util::print_err;
use anyhow::Result;
use evm_store::AtlasStore;
use evm_store::contracts::{CatalogEntry, CatalogInfo, Columns, DecompilationEntry};
use std::io::Write;
use std::ops::ControlFlow;
use std::path::PathBuf;

#[derive(clap::Args)]
pub struct Args {
    #[arg(long, default_value = "data/atlas.db")]
    pub db: PathBuf,
    /// This command has no output for people.
    #[arg(long, value_enum, default_value_t = Format::Ndjson)]
    pub format: Format,
    /// Only contracts with a verified source.
    #[arg(long)]
    pub verified: bool,
    /// Also print a catalog that is marked as blind. For programs that only report totals over it.
    #[arg(long)]
    pub blind: bool,
    /// Extra fields for each record. They can be large.
    #[arg(long, value_enum, value_delimiter = ',')]
    pub include: Vec<Include>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum Include {
    Bytecode,
    /// The ABI of the verified source
    Abi,
    /// The verified source files with their settings, as they were stored
    Sources,
    /// What passes made of the contract, a model for example
    Decompilations,
}

pub fn run(args: Args) -> Result<ExitCode> {
    if args.format != Format::Ndjson {
        print_err(format_args!("error: export only has --format ndjson"));
        return Ok(ExitCode::Usage);
    }
    export(&args, std::io::stdout().lock())
}

fn export(args: &Args, out: impl Write) -> Result<ExitCode> {
    let mut stream = Stream::start(out, "export")?;
    let columns = Columns {
        bytecode: args.include.contains(&Include::Bytecode),
        abi: args.include.contains(&Include::Abi),
        sources: args.include.contains(&Include::Sources),
        decompilations: args.include.contains(&Include::Decompilations),
    };
    // Without `frozen`, what the first record says could be outdated for the contracts behind it.
    let opened = AtlasStore::open_existing(&args.db)
        .and_then(AtlasStore::frozen)
        .and_then(|store| Ok((store.info()?, store)));
    let (info, store) = match opened {
        Ok(opened) => opened,
        Err(err) => return fail(stream, ExitCode::Fatal, ErrorCode::Io, format!("{err:#}")),
    };
    if is_blind(&info) && !args.blind {
        let message = "this catalog is blind: nobody may look at one of its contracts. A program that only \
                       reports totals can use --blind";
        return fail(stream, ExitCode::Usage, ErrorCode::Usage, message.into());
    }
    stream.emit(Record::Catalog(v1::Catalog {
        chain_id: info.chain_id,
        split: info.split,
    }))?;
    let mut index = 0;
    let done = store.for_each_contract(columns, args.verified, |entry| {
        let record = match entry {
            Ok(entry) => Record::Stored(Box::new(stored_record(index, entry))),
            Err(err) => Record::Error(v1::Error {
                index: Some(index),
                code: ErrorCode::Io,
                message: format!("{err:#}"),
            }),
        };
        stream.emit(record)?;
        index += 1;
        // A client that has stopped reading does not need the rest.
        Ok(if stream.is_closed() {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        })
    });
    match done {
        Ok(()) => Ok(stream.finish()?),
        Err(err) => fail(stream, ExitCode::Fatal, ErrorCode::Io, format!("{err:#}")),
    }
}

/// The Python tools mark the catalog with contracts that nobody has looked at, so that scores on it say
/// something about contracts in general.
fn is_blind(info: &CatalogInfo) -> bool {
    info.split.as_deref() == Some("holdout")
}

fn stored_record(index: u64, entry: CatalogEntry) -> v1::Stored {
    v1::Stored {
        index,
        codehash: entry.codehash,
        raw_len: entry.raw_len,
        address: entry.address.map(|entry| v1::Address {
            address: entry.address,
            block_number: entry.block_number,
            source: entry.source,
            proxy_impl_addr: entry.proxy_impl_addr,
        }),
        verified: entry.verified.map(|verified| v1::Verified {
            provider: verified.provider,
            contract_name: verified.contract_name,
            compiler: verified.compiler,
            compiler_version: verified.compiler_version,
            match_type: verified.match_type,
            abi_json: verified.abi_json,
            sources_json: verified.sources_json,
        }),
        bytecode: entry
            .bytecode
            .map(|code| format!("0x{}", hex::encode(code))),
        decompilations: entry
            .decompilations
            .map(|all| all.into_iter().map(decompilation).collect()),
    }
}

fn decompilation(entry: DecompilationEntry) -> v1::Decompilation {
    v1::Decompilation {
        pass_name: entry.pass_name,
        model: entry.model,
        source_code: entry.source_code,
        reasoning_effort: entry.reasoning_effort,
        summary_json: entry.summary_json,
        prompt_tokens: entry.prompt_tokens,
        completion_tokens: entry.completion_tokens,
        elapsed_ms: entry.elapsed_ms,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use evm_store::contracts::{AddressEntry, VerifiedEntry};
    use serde_json::{Value, json};
    use std::path::Path;

    #[test]
    fn only_the_holdout_is_blind() {
        let blind = |split: Option<&str>| {
            is_blind(&CatalogInfo {
                chain_id: Some(1),
                split: split.map(Into::into),
            })
        };
        assert_eq!(
            [None, Some("dev"), Some("holdout")].map(blind),
            [false, false, true]
        );
    }

    /// Another process adds a contract as soon as the record about the catalog is out.
    struct Meanwhile<'a> {
        db: &'a Path,
        seen: Vec<u8>,
    }

    impl Write for Meanwhile<'_> {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.seen.extend(bytes);
            if bytes == b"\n" && self.seen.iter().filter(|byte| **byte == b'\n').count() == 2 {
                let address = Some("0x1111111111111111111111111111111111111111");
                let mut store = AtlasStore::open(self.db).unwrap();
                store
                    .upsert_bytecode(&[0], address, Some(1), "test", None)
                    .unwrap();
            }
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn all_records_are_from_one_moment() {
        let name = format!("evm-atlas-one-moment-{}", std::process::id());
        let dir = std::env::temp_dir().join(name);
        std::fs::create_dir_all(&dir).unwrap();
        let args = Args {
            db: dir.join("atlas.db"),
            format: Format::Ndjson,
            verified: false,
            blind: false,
            include: Vec::new(),
        };
        AtlasStore::open(&args.db).unwrap();
        let [mut before, mut after] = [Vec::new(), Vec::new()];
        let mut during = Meanwhile {
            db: &args.db,
            seen: Vec::new(),
        };
        export(&args, &mut before).unwrap();
        export(&args, &mut during).unwrap();
        export(&args, &mut after).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        let [before, during, after] =
            [before, during.seen, after].map(|out| String::from_utf8(out).unwrap());
        // It says that no address has a chain, so there must be no contract with an address behind it.
        assert_eq!(during, before);
        assert!(after.contains(r#""type":"stored""#), "{after}");
    }

    fn entry(abi_json: &str) -> CatalogEntry {
        CatalogEntry {
            codehash: "0xaa".into(),
            raw_len: 2,
            address: Some(AddressEntry {
                address: "0xbb".into(),
                block_number: Some(3),
                source: "rpc".into(),
                proxy_impl_addr: Some("0xcc".into()),
            }),
            bytecode: Some(vec![0x00, 0xff]),
            verified: Some(VerifiedEntry {
                provider: "sourcify_v2".into(),
                contract_name: Some("A".into()),
                compiler: Some("solc".into()),
                compiler_version: Some("0.8.28".into()),
                match_type: Some("match".into()),
                abi_json: Some(abi_json.into()),
                sources_json: Some(r#"{"files": {}}"#.into()),
            }),
            decompilations: Some(vec![DecompilationEntry {
                pass_name: "semantic_v1".into(),
                model: "m".into(),
                source_code: "contract A {\n}".into(),
                reasoning_effort: Some("low".into()),
                summary_json: Some("{}".into()),
                prompt_tokens: Some(1),
                completion_tokens: Some(2),
                elapsed_ms: Some(3),
            }]),
        }
    }

    #[test]
    fn a_record_has_all_that_the_catalog_has() {
        // Line breaks in a stored text must not end the line of the record, and Sourcify has such numbers.
        let abi = "[\n  {\"gas\": 13211877381977778000000000000000000000001}\n]";
        let record = stored_record(7, entry(abi));
        let line = serde_json::to_string(&Record::Stored(Box::new(record))).unwrap();
        assert!(!line.contains('\n'));
        assert_eq!(
            serde_json::from_str::<Value>(&line).unwrap(),
            json!({
                "type": "stored",
                "index": 7,
                "codehash": "0xaa",
                "raw_len": 2,
                "address": {"address": "0xbb", "block_number": 3, "source": "rpc", "proxy_impl_addr": "0xcc"},
                "bytecode": "0x00ff",
                "verified": {
                    "provider": "sourcify_v2",
                    "contract_name": "A",
                    "compiler": "solc",
                    "compiler_version": "0.8.28",
                    "match_type": "match",
                    "abi_json": abi,
                    "sources_json": r#"{"files": {}}"#,
                },
                "decompilations": [{
                    "pass_name": "semantic_v1",
                    "model": "m",
                    "source_code": "contract A {\n}",
                    "reasoning_effort": "low",
                    "summary_json": "{}",
                    "prompt_tokens": 1,
                    "completion_tokens": 2,
                    "elapsed_ms": 3,
                }],
            })
        );
    }
}
