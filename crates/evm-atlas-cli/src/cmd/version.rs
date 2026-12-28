use crate::api::v1::{self, ExitCode, Record, Stream};
use crate::cmd::Format;
use crate::util::print;
use anyhow::Result;

#[derive(clap::Args)]
pub struct Args {
    #[arg(long, value_enum, default_value_t = Format::Human)]
    pub format: Format,
}

pub fn run(args: Args) -> Result<ExitCode> {
    let engine_version = env!("CARGO_PKG_VERSION");
    match args.format {
        Format::Human => {
            print(&format!(
                "evm-atlas {engine_version} (contract {} v{})\n",
                v1::CONTRACT,
                v1::CONTRACT_VERSION
            ))?;
            Ok(ExitCode::Ok)
        }
        Format::Ndjson => {
            let mut stream = Stream::start(std::io::stdout().lock(), "version")?;
            stream.emit(Record::Version(v1::Version {
                contract: v1::CONTRACT.into(),
                contract_version: v1::CONTRACT_VERSION,
                engine_version: engine_version.into(),
            }))?;
            Ok(stream.finish()?)
        }
    }
}
