//! amfi — allowlist ad-hoc signed binaries to carry Apple-private entitlements.

mod amfid;
mod apply;
mod cf;
mod cli;
mod codesign;
mod config;
mod daemon;
mod err;
mod prefs;
mod service;
mod sys;
mod util;

use clap::Parser;
use cli::{Cli, Cmd};
use err::Result;

fn main() {
    // The amfid poke: validating this ad-hoc signed binary starts amfid and
    // makes it build its singleton. Must stay first, do nothing else, and
    // bypass clap (which would reject the bare `--nop`).
    if std::env::args().nth(1).as_deref() == Some("--nop") {
        return;
    }

    let result = match Cli::parse().cmd {
        Cmd::Allow(a) => cli::allow(&a),
        Cmd::Remove { key } => cli::remove(&key),
        Cmd::List => cli::list(),
        Cmd::Status => cli::status(),
        Cmd::Install => service::install(),
        Cmd::Uninstall => service::uninstall(),
        Cmd::Daemon => daemon::run(),
        Cmd::Probe => probe(),
        Cmd::Hashes { path } => hashes(&path),
        Cmd::Requirement => requirement(),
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
