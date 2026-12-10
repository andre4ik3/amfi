//! User-facing commands.

use crate::amfid::Layout;
use crate::apply::apply;
use crate::cf::{self, Val};
use crate::err::Result;
use crate::{bail, codesign, config, prefs, sys};
use clap::{ArgGroup, Args, Parser, Subcommand};
use std::path::{Path, PathBuf};

#[derive(Parser)]
#[command(
    name = "amfi",
    version,
    about = "Allowlist ad-hoc signed binaries to carry Apple-private entitlements",
    after_help = "allow and remove need sudo. The daemon is installed by the package or nix-darwin."
)]
pub struct Cli {
    #[command(subcommand)]
    pub cmd: Cmd,
}

#[derive(Subcommand)]
pub enum Cmd {
    /// Allowlist a bundle's main executable, a Mach-O file, a cdhash, or a rule
    Allow(AllowArgs),
    /// Drop an allowlist entry (by name, path, or cdhash)
    Remove {
        /// Name (as `list` shows it), path, or cdhash
        key: String,
    },
    /// Show allowlist entries
    List,
    /// Show policy state
    Status,
    /// Run the reconciler (launchd invokes this)
    #[command(hide = true)]
    Daemon,
    /// Do nothing (amfi runs itself with this to make amfid validate it)
    #[command(hide = true)]
    Nop,
    /// Diagnostic: resolve the layout, attach amfid, report its state
    Probe,
    /// Diagnostic: print the cdhashes of a path
    Hashes {
        /// A bundle or Mach-O file
        path: PathBuf,
    },
    /// Diagnostic: print the stock and compiled requirement
    Requirement,
}

/// One of `<path>`, `--hash`, `--requirement`, or `--team` picks the entry kind.
#[derive(Args)]
#[command(group = ArgGroup::new("mode").required(true).args(["path", "hash", "requirement", "team"]))]
pub struct AllowArgs {
    /// A bundle's main executable or a Mach-O file
    path: Option<String>,
    /// A raw 40-hex cdhash
    #[arg(long, value_name = "CDHASH")]
    hash: Option<String>,
    /// A code-requirement clause
    #[arg(long, value_name = "CLAUSE")]
    requirement: Option<String>,
    /// Name for a --requirement entry
    #[arg(long)]
    name: Option<String>,
    /// A team identifier (with --identifier)
    #[arg(long, requires = "identifier", value_name = "TEAMID")]
    team: Option<String>,
    /// A bundle identifier (with --team)
    #[arg(long)]
    identifier: Option<String>,
}

fn require_root(action: &str) -> Result<()> {
    if !sys::is_root() {
        bail!("`amfi {action}` needs root; run it with sudo");
    }
    Ok(())
}

/// `amfi allow …` — add an entry (a cdhash, a raw requirement clause, or a
/// team/identifier rule) and make amfid adopt it.
pub fn allow(a: &AllowArgs) -> Result<()> {
    require_root("allow")?;
    let entry = build_entry(a)?;
    for clause in &entry.clauses {
        codesign::compiles(&format!("({clause})"))?; // reject a bad clause before writing
    }
    config::upsert(entry.clone())?;
    let layout = Layout::resolve()?;
    match apply(&layout) {
        Ok(a) => {
            let n = entry.clauses.len();
            println!(
                "allowed {} ({} clause{}); amfid adopted the policy (pid {})",
                entry.name,
                n,
                if n == 1 { "" } else { "s" },
                a.amfid_pid
            );
            Ok(())
        }
        Err(e) => {
            // Roll back so a failed apply leaves no phantom entry.
            let _ = config::remove(&entry.name);
            Err(e)
        }
    }
}

fn build_entry(a: &AllowArgs) -> Result<config::Entry> {
    let now = Some(cf::now_unix());
    // clap's required `mode` group guarantees exactly one of these is set.
    if let Some(hash) = &a.hash {
        let hash = hash.to_lowercase();
        if hash.len() != 40 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            bail!("a cdhash is exactly 40 hex characters");
        }
        Ok(config::Entry {
            clauses: vec![format!("cdhash H\"{hash}\"")],
            name: hash,
            kind: "hash".into(),
            path: None,
            resolved: None,
            added: now,
        })
    } else if let Some(clause) = &a.requirement {
        codesign::compiles(&format!("({clause})"))?;
        let name = a.name.clone().unwrap_or_else(|| {
            format!(
                "requirement:{}",
                clause.chars().take(24).collect::<String>()
            )
        });
        Ok(config::Entry {
            clauses: vec![clause.clone()],
            name,
            kind: "requirement".into(),
            path: None,
            resolved: None,
            added: now,
        })
    } else if let Some(team) = &a.team {
        let identifier = a
            .identifier
            .as_deref()
            .expect("clap: --team requires --identifier");
        let clause = format!(
            "identifier \"{identifier}\" and anchor apple generic and certificate leaf[subject.OU] = \"{team}\""
        );
        Ok(config::Entry {
            clauses: vec![clause],
            name: identifier.to_string(),
            kind: "team".into(),
            path: None,
            resolved: None,
            added: now,
        })
    } else {
        describe(Path::new(
            a.path.as_deref().expect("clap: a mode is required"),
        ))
    }
}

/// `amfi remove <name | path | cdhash>`
pub fn remove(key: &str) -> Result<()> {
    require_root("remove")?;
    match config::remove(key)? {
        None => bail!("no amfi entry matches {key:?}"),
        Some(name) => {
            let layout = Layout::resolve()?;
            apply(&layout)?;
            println!("removed {name}; amfid policy updated");
            Ok(())
        }
    }
}

/// `amfi list`
pub fn list() -> Result<()> {
    let own = config::load_own();
    let third = config::third_party();
    if own.is_empty() && third.is_empty() {
        println!("(no entries)");
        return Ok(());
    }
    for e in own {
        let when = e.added.map(cf::format_date).unwrap_or_else(|| "-".into());
        let src = e.path.as_deref().unwrap_or("-");
        println!("{}  [{}]  added {}  {}", e.name, e.kind, when, src);
        for c in &e.clauses {
            println!("    {}{c}", breadth_hint(c));
        }
    }
    for (file, clauses) in third {
        println!("{file}  [drop-in]");
        for c in &clauses {
            println!("    {}{c}", breadth_hint(c));
        }
    }
    Ok(())
}

/// `amfi status`
pub fn status() -> Result<()> {
    let enforcement = sysctl_int("vm.cs_system_enforcement");
    println!(
        "code-signing enforcement      {}",
        yesno(enforcement == Some(1))
    );

    let owner = prefs::owner()?;
    println!(
        "preference file               {}",
        match &owner {
            None => "absent".to_string(),
            Some(m) if m == prefs::MANAGED_BY => "owned by amfi".to_string(),
            Some(other) => format!("owned by {other} (not amfi)"),
        }
    );

    let daemon = if daemon_loaded() {
        "running"
    } else {
        "not installed"
    };
    println!("daemon                        {daemon}");

    let own = config::load_own().len();
    let third = config::third_party().len();
    let clauses = config::all_clauses().len();
    println!("allowlist                     {own} amfi entries, {third} drop-in files, {clauses} clauses");

    if sys::is_root() {
        let layout = Layout::resolve()?;
        let amfid = crate::amfid::Amfid::attach(&layout)?;
        let gate = amfid.gate(&layout)? == 1;
        let unsafe_off = amfid.unsafe_linking(&layout)? == 0;
        let has_policy = amfid.restricted_requirement(&layout)? != 0;
        let live = gate && unsafe_off && has_policy && owner.as_deref() == Some(prefs::MANAGED_BY);
        println!("amfid pid                     {}", amfid.pid());
        println!("amfid honouring policy        {}", yesno(gate));
        println!(
            "unsafe dynamic linking        {}",
            if unsafe_off { "off" } else { "ON (unsafe!)" }
        );
        println!("\npolicy live                   {}", yesno(live));
    } else {
        println!("\n(run as root to read amfid's live state)");
    }
    Ok(())
}

/// Classify a path and build its cdhash clauses.
fn describe(path: &Path) -> Result<config::Entry> {
    if !path.exists() {
        bail!("no such path: {}", path.display());
    }
    let resolved = std::fs::canonicalize(path)?;
    let is_bundle = resolved.is_dir();
    let clauses = codesign::cdhash_clauses(&resolved)?;
    let name = bundle_id(&resolved)
        .or_else(|| {
            resolved
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
        })
        .unwrap_or_else(|| resolved.display().to_string());
    Ok(config::Entry {
        name,
        clauses,
        kind: if is_bundle { "bundle" } else { "file" }.into(),
        path: Some(path.display().to_string()),
        resolved: Some(resolved.display().to_string()),
        added: Some(cf::now_unix()),
    })
}

/// A marker for clauses broader than a single binary, so `list` makes the grant
/// visible.
fn breadth_hint(clause: &str) -> &'static str {
    if clause.trim_start().starts_with("cdhash") {
        ""
    } else {
        "⚠ broad: "
    }
}

/// The CFBundleIdentifier of a bundle, if it has one.
fn bundle_id(bundle: &Path) -> Option<String> {
    for rel in ["Contents/Info.plist", "Info.plist"] {
        let info: PathBuf = bundle.join(rel);
        if let Ok(bytes) = std::fs::read(&info) {
            if let Some(Val::Dict(d)) = cf::plist_from_bytes(&bytes) {
                if let Some(id) = d.get("CFBundleIdentifier").and_then(Val::as_str) {
                    return Some(id.to_string());
                }
            }
        }
    }
    None
}

/// The launchd label of the policy daemon, which the `.pkg` or the nix-darwin
/// module installs — the tool no longer manages the job itself.
const DAEMON_LABEL: &str = "dev.andre4ik3.amfi";

/// Whether the policy daemon is loaded in launchd.
fn daemon_loaded() -> bool {
    std::process::Command::new("/bin/launchctl")
        .args(["print", &format!("system/{DAEMON_LABEL}")])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn sysctl_int(name: &str) -> Option<i32> {
    use std::ffi::c_void;
    let mut v: i32 = 0;
    let mut len = std::mem::size_of::<i32>();
    let c = sys::cstr(name);
    let rc = unsafe {
        sys::sysctlbyname(
            c.as_ptr(),
            &mut v as *mut i32 as *mut c_void,
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    (rc == 0).then_some(v)
}

fn yesno(b: bool) -> &'static str {
    if b {
        "yes"
    } else {
        "no"
    }
}
