//! Install and remove the LaunchDaemon that runs the reconciler as root.

use crate::cf::{self, Val};
use crate::err::Result;
use crate::sys::is_root;
use crate::{bail, ensure, prefs, util};
use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;

pub const LABEL: &str = "dev.andre4ik3.amfi";
const BINARY: &str = "/usr/local/bin/amfi";
const JOB: &str = "/Library/LaunchDaemons/dev.andre4ik3.amfi.plist";
const LOG: &str = "/Library/Logs/dev.andre4ik3.amfi.log";

/// `amfi install` — place the binary and LaunchDaemon, then start it.
pub fn install() -> Result<()> {
    ensure!(is_root(), "`amfi install` needs root; run it with sudo");
    // Clean slate: never adopt a preference file owned by another tool.
    prefs::ensure_ours_or_absent()?;

    install_binary()?;
    write_job()?;
    bootstrap()?;
    println!("installed dev.andre4ik3.amfi. the daemon is running; run `amfi status` to check it.");
    Ok(())
}

/// `amfi uninstall` — stop the daemon and drop the policy. Leaves the config
/// domain and the binary in place.
pub fn uninstall() -> Result<()> {
    ensure!(is_root(), "`amfi uninstall` needs root; run it with sudo");
    // off refuses to touch a preference file owned by another tool.
    prefs::ensure_ours_or_absent()?;

    if loaded() {
        run(&["bootout", &format!("system/{LABEL}")])?;
    }
    prefs::remove()?;
    rm(JOB)?;
    println!(
        "removed the daemon and the amfid policy.\n\
         the entries dir ({}) and {BINARY} remain; delete them to finish removing.\n\
         amfid keeps cached verdicts until it restarts.",
        crate::config::DIR
    );
    Ok(())
}

/// Copy the running binary to the canonical path (unless already there),
/// preserving its ad-hoc signature, as root:wheel 0755.
fn install_binary() -> Result<()> {
    let exe = std::env::current_exe()?;
    let target = Path::new(BINARY);
    if exe == target {
        return Ok(());
    }
    if let Some(dir) = target.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let bytes = std::fs::read(&exe)?;
    util::write_atomic(target, &bytes, 0o755)
}

fn write_job() -> Result<()> {
    let mut d = BTreeMap::new();
    d.insert("Label".to_string(), Val::Str(LABEL.to_string()));
    d.insert(
        "ProgramArguments".to_string(),
        Val::Arr(vec![
            Val::Str(BINARY.to_string()),
            Val::Str("daemon".to_string()),
        ]),
    );
    d.insert("RunAtLoad".to_string(), Val::Bool(true));
    d.insert("KeepAlive".to_string(), Val::Bool(true));
    d.insert(
        "ProcessType".to_string(),
        Val::Str("Interactive".to_string()),
    );
    d.insert("StandardOutPath".to_string(), Val::Str(LOG.to_string()));
    d.insert("StandardErrorPath".to_string(), Val::Str(LOG.to_string()));
    let xml = cf::plist_to_xml(&Val::Dict(d))
        .ok_or_else(|| crate::err::Error("cannot serialize the LaunchDaemon plist".into()))?;
    util::write_atomic(Path::new(JOB), &xml, 0o644)
}

/// Load the job fresh: launchd keeps a loaded job's definition, so a changed plist
/// takes effect only through bootout + bootstrap (kickstart reuses the old one).
fn bootstrap() -> Result<()> {
    if loaded() {
        run(&["bootout", &format!("system/{LABEL}")])?;
    }
    run(&["bootstrap", "system", JOB])
}

fn loaded() -> bool {
    Command::new("/bin/launchctl")
        .args(["print", &format!("system/{LABEL}")])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn run(args: &[&str]) -> Result<()> {
    let status = Command::new("/bin/launchctl").args(args).status()?;
    ensure!(status.success(), "launchctl {} failed", args.join(" "));
    Ok(())
}

fn rm(path: &str) -> Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => bail!("cannot remove {path}: {e}"),
    }
}
