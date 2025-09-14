pub mod commands;

use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "securevault")]
#[command(about = "🔐 Gestionnaire de mots de passe CLI")]
#[command(version = "1.0.0")]
pub struct Cli {
    #[arg(short, long, default_value = "vault.sv")]
    pub vault: PathBuf,

    #[arg(short, long)]
    pub verbose: bool,

    #[arg(long)]
    pub no_color: bool,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    Init,
    Add {
        #[arg(short, long)]
        title: Option<String>,
        #[arg(short, long)]
        username: Option<String>,
        #[arg(short, long)]
        password: Option<String>,
        #[arg(long)]
        url: Option<String>,
        #[arg(short, long)]
        category: Option<String>,
        #[arg(short, long)]
        generate: bool,
        #[arg(short, long, default_value = "16")]
        length: Option<usize>,
    },
    List {
        #[arg(short, long)]
        category: Option<String>,
        #[arg(short, long)]
        search: Option<String>,
        #[arg(short, long)]
        detailed: bool,
    },
    Show {
        id_or_title: String,
        #[arg(short, long)]
        reveal: bool,
    },
    Generate {
        #[arg(short, long, default_value = "16")]
        length: usize,
        #[arg(short, long, default_value = "1")]
        count: usize,
        #[arg(short, long)]
        symbols: bool,
        #[arg(short, long)]
        passphrase: bool,
        #[arg(short, long)]
        words: Option<usize>,
    },
    Search {
        query: String,
    },
    Stats,
    Backup {
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    Export {
        #[arg(short, long)]
        output: PathBuf,
    },
    Import {
        #[arg(short, long)]
        input: PathBuf,
    },
    Verify,
    ChangeMaster,
}