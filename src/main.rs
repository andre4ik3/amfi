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

use err::Result;
use std::path::PathBuf;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(String::as_str).unwrap_or("help");
    let rest = &args[args.len().min(2)..];

    // The amfid poke: validating this ad-hoc signed binary starts amfid and
    // makes it build its singleton. Must stay first and do nothing else.
    if cmd == "--nop" {
        return;
    }

    let result = match cmd {
        "allow" => cli::allow(rest),
        "remove" => cli::remove(rest),
        "list" => cli::list(),
        "status" => cli::status(),
        "install" => service::install(),
        "uninstall" => service::uninstall(),
        "daemon" => daemon::run(),
        // Diagnostics.
        "probe" => probe(),
        "hashes" => hashes(rest.first()),
        "requirement" => requirement(),
        "help" | "-h" | "--help" => {
            usage();
            Ok(())
        }
        other => {
            eprintln!("amfi: unknown command '{other}'\n");
            usage();
            std::process::exit(2);
        }
    };

    if let Err(e) = result {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

fn usage() {
    eprintln!(
        "usage: amfi <command>\n\
         \n\
           allow <path>            allowlist a bundle's main executable or a Mach-O file\n\
           allow --hash <cdhash>   allowlist a raw cdhash\n\
           remove <name|path|hash> drop an allowlist entry\n\
           list                    show allowlist entries\n\
           status                  show policy state\n\
           install                 install and start the policy daemon\n\
           uninstall               stop the daemon and drop the policy\n\
         \n\
         allow, remove, install, uninstall need sudo. Diagnostics: probe, hashes <path>, requirement."
    );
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
fn hashes(path: Option<&String>) -> Result<()> {
    let path = path.ok_or_else(|| err::Error("usage: amfi hashes <path>".into()))?;
    for h in codesign::cdhashes(&PathBuf::from(path))? {
        println!("{h}");
    }
    Ok(())
}

/// Diagnostic: print the stock requirement and the compiled requirement for it.
fn requirement() -> Result<()> {
    let stock = codesign::stock_requirement()?;
    println!("stock:    {stock}");
    let self_hashes = codesign::cdhashes(&std::env::current_exe()?)?;
    let compiled = codesign::compile_requirement(&stock, &self_hashes)?;
    println!("compiled: {compiled}");
    Ok(())
}
