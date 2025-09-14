use clap::Parser;
use securevault::cli::{Cli, commands::CommandHandler};
use anyhow::Result;

fn main() -> Result<()> {
    let cli = Cli::parse();

    let mut handler = CommandHandler::new(cli.vault, cli.verbose, cli.no_color);
    handler.execute(cli.command)?;

    Ok(())
}