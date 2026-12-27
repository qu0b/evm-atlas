use crate::api::v1;
use crate::util::print_err;
use anyhow::{Context, Result, bail};
use std::path::PathBuf;

#[derive(clap::Args)]
#[group(required = true, multiple = false)]
pub struct Args {
    /// Write the generated contract schema into DIR.
    #[arg(long, value_name = "DIR")]
    pub write: Option<PathBuf>,
    /// Fail if the schema in DIR differs from the generated one.
    #[arg(long, value_name = "DIR")]
    pub check: Option<PathBuf>,
}

pub fn run(args: Args) -> Result<()> {
    let generated = v1::schema_json();
    if let Some(dir) = args.write {
        std::fs::create_dir_all(&dir)
            .with_context(|| format!("failed to create {}", dir.display()))?;
        let path = dir.join(v1::SCHEMA_FILE);
        std::fs::write(&path, generated)
            .with_context(|| format!("failed to write {}", path.display()))?;
        print_err(format_args!("wrote {}", path.display()));
    } else if let Some(dir) = args.check {
        let path = dir.join(v1::SCHEMA_FILE);
        let on_disk = std::fs::read_to_string(&path)
            .with_context(|| format!("failed to read {}", path.display()))?;
        if on_disk != generated {
            bail!(
                "{} is out of date with the CLI contract; regenerate it with `evm-atlas schema --write {}`",
                path.display(),
                dir.display()
            );
        }
        print_err(format_args!("{} is up to date", path.display()));
    }
    Ok(())
}
