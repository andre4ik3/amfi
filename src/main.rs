mod amfid;
mod apply;
mod cli;
mod codesign;
mod config;
mod daemon;
mod prefs;
mod sys;

use clap::{CommandFactory, Parser};
use cli::{Cli, Cmd};

fn main() -> anyhow::Result<()> {
    // Default to info so the daemon's progress lands in its log without
    // RUST_LOG set; the env var still overrides.
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();

    match Cli::parse().cmd {
        Cmd::Allow(a) => cli::allow(a),
        Cmd::Remove { key } => cli::remove(&key),
        Cmd::List => cli::list(),
        Cmd::Status => cli::status(),
        Cmd::Daemon => daemon::run(),
        Cmd::Hash { path } => cli::hash(&path),
        Cmd::Nop => Ok(()),
        Cmd::Completions { shell } => {
            let mut cmd = Cli::command();
            clap_complete::generate(shell, &mut cmd, "amfi", &mut std::io::stdout());
            Ok(())
        }
    }
}
