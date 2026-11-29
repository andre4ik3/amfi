//! amfi — allowlist ad-hoc signed binaries to carry Apple-private entitlements.

mod amfid;
mod cf;
mod codesign;
mod config;
mod err;
mod sys;

use err::Result;
use std::path::PathBuf;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(String::as_str).unwrap_or("help");

    // The amfid poke: validating this ad-hoc signed binary starts amfid and
    // makes it build its singleton. Must stay first and do nothing else.
    if cmd == "--nop" {
        return;
    }

    let result = match cmd {
        "probe" => probe(),
        "hashes" => hashes(args.get(2)),
        "requirement" => requirement(),
        "list" => list(),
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
           probe             read amfid's policy state (diagnostic; needs root)\n\
         \n\
         (more commands land as the tool is built out)"
    );
}

/// Read-only diagnostic: resolve the layout, attach amfid, report its state.
fn probe() -> Result<()> {
    let layout = amfid::Layout::resolve()?;
    let amfid = amfid::Amfid::attach(&layout)?;
    println!("amfid pid                     {}", amfid.pid());
    println!("_isRunningInternalBuild       {}", amfid.gate(&layout)?);
    println!("_allowUnsafeDynamicLinking    {}", amfid.unsafe_linking(&layout)?);
    println!("_restrictedRequirement        {:#x}", amfid.restricted_requirement(&layout)?);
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

/// List allowlist entries.
fn list() -> Result<()> {
    let entries = config::load();
    if entries.is_empty() {
        println!("(no entries)");
        return Ok(());
    }
    for e in entries {
        let when = e.added.map(cf::format_date).unwrap_or_else(|| "-".into());
        let src = e.path.as_deref().unwrap_or("-");
        println!("{}  [{}]  {}  {}", e.name, e.kind, when, src);
        for h in e.hashes {
            println!("    {h}");
        }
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
    // The injection guard must reject a hash-shaped string that is not 40 hex.
    match codesign::compile_requirement(&stock, &["\" or anchor apple //".to_string()]) {
        Err(_) => println!("injection: rejected (good)"),
        Ok(_) => println!("injection: NOT rejected (BUG)"),
    }
    Ok(())
}
