//! User-facing commands.

use crate::amfid::Layout;
use crate::apply::apply;
use crate::cf::{self, Val};
use crate::err::Result;
use crate::{bail, codesign, config, prefs, service, sys};
use std::path::{Path, PathBuf};

fn require_root(action: &str) -> Result<()> {
    if !sys::is_root() {
        bail!("`amfi {action}` needs root; run it with sudo");
    }
    Ok(())
}

const ALLOW_USAGE: &str = "usage: amfi allow <path>\n\
    \x20            amfi allow --hash <cdhash>\n\
    \x20            amfi allow --requirement '<code requirement clause>' [--name <name>]\n\
    \x20            amfi allow --team <TEAMID> --identifier <bundle id>";

/// `amfi allow …` — add an entry (a cdhash, a raw requirement clause, or a
/// team/identifier rule) and make amfid adopt it.
pub fn allow(args: &[String]) -> Result<()> {
    require_root("allow")?;
    let entry = build_entry(args)?;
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

fn build_entry(args: &[String]) -> Result<config::Entry> {
    let now = Some(cf::now_unix());
    match args.first().map(String::as_str) {
        Some("--hash") => {
            let hash = args.get(1).ok_or_else(|| err(ALLOW_USAGE))?.to_lowercase();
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
        }
        Some("--requirement") => {
            let clause = args.get(1).ok_or_else(|| err(ALLOW_USAGE))?.to_string();
            codesign::compiles(&format!("({clause})"))?;
            let name = flag(args, "--name").map(str::to_string).unwrap_or_else(|| {
                format!("requirement:{}", &clause.chars().take(24).collect::<String>())
            });
            Ok(config::Entry { clauses: vec![clause], name, kind: "requirement".into(), path: None, resolved: None, added: now })
        }
        Some("--team") => {
            let team = args.get(1).ok_or_else(|| err(ALLOW_USAGE))?;
            let identifier = flag(args, "--identifier").ok_or_else(|| err(ALLOW_USAGE))?;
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
        }
        Some(p) if !p.starts_with('-') => describe(Path::new(p)),
        _ => Err(err(ALLOW_USAGE)),
    }
}

/// `amfi remove <name | path | cdhash>`
pub fn remove(args: &[String]) -> Result<()> {
    require_root("remove")?;
    let key = args.first().ok_or_else(|| err("usage: amfi remove <name | path | cdhash>"))?;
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
    println!("code-signing enforcement      {}", yesno(enforcement == Some(1)));

    let owner = prefs::owner()?;
    println!(
        "preference file               {}",
        match &owner {
            None => "absent".to_string(),
            Some(m) if m == prefs::MANAGED_BY => "owned by amfi".to_string(),
            Some(other) => format!("owned by {other} (not amfi)"),
        }
    );

    let loaded = std::process::Command::new("/bin/launchctl")
        .args(["print", &format!("system/{}", service::LABEL)])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    println!("daemon                        {}", if loaded { "running" } else { "not installed" });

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
        println!("unsafe dynamic linking        {}", if unsafe_off { "off" } else { "ON (unsafe!)" });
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
        .or_else(|| resolved.file_name().map(|n| n.to_string_lossy().into_owned()))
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

fn flag<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).map(String::as_str)
}

fn sysctl_int(name: &str) -> Option<i32> {
    use std::ffi::c_void;
    let mut v: i32 = 0;
    let mut len = std::mem::size_of::<i32>();
    let c = sys::cstr(name);
    let rc = unsafe {
        sys::sysctlbyname(c.as_ptr(), &mut v as *mut i32 as *mut c_void, &mut len, std::ptr::null_mut(), 0)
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

fn err(s: &str) -> crate::err::Error {
    crate::err::Error(s.to_string())
}
