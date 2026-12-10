mod amfid;
mod apply;
mod cf;
mod cli;
mod codesign;
mod config;
mod daemon;
mod err;
mod prefs;
mod sys;
mod util;

use clap::Parser;
use cli::{Cli, Cmd};
use err::Result;

fn main() {
    // Default to info so the daemon's progress lands in its log without
    // RUST_LOG set; the env var still overrides.
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();

    let result = match Cli::parse().cmd {
        Cmd::Allow(a) => cli::allow(&a),
        Cmd::Remove { key } => cli::remove(&key),
        Cmd::List => cli::list(),
        Cmd::Status => cli::status(),
        Cmd::Daemon => daemon::run(),
        Cmd::Probe => probe(),
        Cmd::Hash { path } => hashes(&path),
        Cmd::Requirement => requirement(),
        // The poke: amfi runs itself with this so the kernel validates its
        // ad-hoc signature, which starts amfid and builds its singleton.
        Cmd::Nop => Ok(()),
    };

    if let Err(e) = result {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

/// Read-only diagnostic: resolve the layout, attach amfid, report its state.
fn probe() -> Result<()> {
    let layout = amfid::Layout::resolve()?;
    let amfid = amfid::Amfid::attach(&layout)?;
    println!("amfid pid                     {}", amfid.pid());
    println!("_isRunningInternalBuild       {}", amfid.gate(&layout)?);
    println!(
        "_allowUnsafeDynamicLinking    {}",
        amfid.unsafe_linking(&layout)?
    );
    println!(
        "_restrictedRequirement        {:#x}",
        amfid.restricted_requirement(&layout)?
    );
    Ok(())
}

/// Diagnostic: print the cdhashes of a path.
fn hashes(path: &std::path::Path) -> Result<()> {
    for h in codesign::cdhashes(path)? {
        println!("{h}");
    }
    Ok(())
}

/// Diagnostic: print the stock requirement and the compiled requirement for it.
fn requirement() -> Result<()> {
    let stock = codesign::stock_requirement()?;
    println!("stock:    {stock}");
    let clauses = codesign::cdhash_clauses(&std::env::current_exe()?)?;
    let compiled = codesign::compile_requirement(&stock, &clauses)?;
    println!("compiled: {compiled}");
    Ok(())
}
