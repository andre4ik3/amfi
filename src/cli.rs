use crate::apply::apply;
use crate::config::{Configuration, EntryKind};
use crate::{codesign, config, sys};
use chrono::Utc;
use clap::{ArgGroup, Args, Parser, Subcommand};
use colored::{ColoredString, Colorize};
use std::path::{Path, PathBuf};

#[derive(Parser)]
#[command(
    name = "amfi",
    version,
    about = "Allowlist ad-hoc signed binaries to carry Apple-private entitlements",
    after_help = "allow and remove need sudo"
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
    /// Print the cdhash(es) of a path
    Hash {
        /// A bundle or Mach-O file
        path: PathBuf,
    },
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

fn require_root(action: &str) -> anyhow::Result<()> {
    if !sys::is_root() {
        anyhow::bail!("`amfi {action}` needs root; run it with sudo");
    }
    Ok(())
}

/// `amfi allow …` — add an entry (a cdhash, a raw requirement clause, or a
/// team/identifier rule) and make amfid adopt it.
pub fn allow(a: &AllowArgs) -> anyhow::Result<()> {
    require_root("allow")?;
    let entry = build_entry(a)?;
    for clause in &entry.clauses {
        codesign::compiles(&format!("({clause})"))?; // reject a bad clause before writing
    }
    let config = Configuration::load();
    let mut exceptions = config.own();
    exceptions.entries.retain(|e| {
        e.name != entry.name && !(entry.resolved.is_some() && e.resolved == entry.resolved)
    });
    exceptions.entries.push(entry.clone());
    exceptions.entries.sort_by(|a, b| a.name.cmp(&b.name));
    config::save_own(&exceptions)?;
    apply(config)?;
    let n = entry.clauses.len();
    println!(
        "✓ Allowed {} ({} clause{})",
        entry.name.purple().bold(),
        n,
        if n == 1 { "" } else { "s" },
    );
    Ok(())
}

fn build_entry(a: &AllowArgs) -> anyhow::Result<config::Entry> {
    let now = Some(Utc::now());
    // clap's required `mode` group guarantees exactly one of these is set.
    if let Some(hash) = &a.hash {
        let hash = hash.to_lowercase();
        if hash.len() != 40 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            anyhow::bail!("a cdhash is exactly 40 hex characters");
        }
        Ok(config::Entry {
            clauses: [format!("cdhash H\"{hash}\"")].into_iter().collect(),
            name: hash,
            kind: EntryKind::Hash,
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
            clauses: [clause.clone()].into_iter().collect(),
            name,
            kind: EntryKind::Requirement,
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
            clauses: [clause].into_iter().collect(),
            name: identifier.to_string(),
            kind: EntryKind::Team,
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
pub fn remove(key: &str) -> anyhow::Result<()> {
    require_root("remove")?;
    let config = Configuration::load();
    let mut exceptions = config.own();
    let found = exceptions
        .entries
        .iter()
        .find(|e| {
            e.name == key
                || e.resolved.as_deref() == Some(key)
                || e.path.as_deref() == Some(key)
                || e.clauses.iter().any(|c| c == key || c.contains(key))
        })
        .map(|e| e.name.clone());
    if let Some(ref name) = found {
        exceptions.entries.retain(|e| &e.name != name);
        config::save_own(&exceptions)?;
    }
    match found {
        None => anyhow::bail!("no amfi entry matches {key:?}"),
        Some(name) => {
            apply(config)?;
            println!("✓ Removed {}", name.purple().bold());
            Ok(())
        }
    }
}

/// `amfi list`
pub fn list() -> anyhow::Result<()> {
    let config = Configuration::load();
    let entries = config.entries();
    let mut entries: Vec<_> = entries.iter().collect();
    entries.sort_by_key(|(key, _)| *key);
    for (entity, exceptions) in entries {
        println!("{}", entity.blue().bold());
        if exceptions.requirements.is_empty() {
            println!("  {}", "(no entries)".dimmed());
            continue;
        }
        for requirement in &exceptions.requirements {
            println!("  {}", requirement.green().bold());
            if entity == config::OWN_KEY {
                for entry in exceptions
                    .entries
                    .iter()
                    .filter(|e| e.clauses.contains(requirement))
                {
                    let when = entry
                        .added
                        .map(|ts| ts.format("%Y-%m-%d %H:%M:%SZ").to_string())
                        .unwrap_or_else(|| "-".into());
                    let src = entry.path.as_deref().unwrap_or("-");
                    println!(
                        "    {}  [{:?}]  added {}  {}",
                        entry.name.purple().bold(),
                        entry.kind,
                        when,
                        src
                    );
                }
            }
        }
    }
    Ok(())
}

/// `amfi status`
pub fn status() -> anyhow::Result<()> {
    let config = Configuration::load();
    let entries = config.entries();

    println!(
        "{:<34} {}",
        "Daemon",
        if daemon_loaded() {
            "Loaded".green()
        } else {
            "Not loaded".red()
        }
        .bold()
    );

    println!(
        "{:<34} {} entities, {} clauses",
        "Configuration",
        entries.len(),
        entries
            .iter()
            .map(|e| e.1.requirements.len())
            .sum::<usize>()
    );

    if sys::is_root() {
        let amfid = crate::amfid::Amfid::attach()?;
        println!();
        println!("{:<34} {}", "amfid: PID", amfid.pid());
        println!(
            "{:<34} {}",
            "amfid: _isRunningInternalBuild",
            yes_no(amfid.is_running_internal_build()? == 1)
        );
        println!(
            "{:<34} {}",
            "amfid: _allowUnsafeDynamicLinking",
            if amfid.allow_unsafe_dynamic_linking()? == 0 {
                "no".green()
            } else {
                "yes (!!! DYLD_INSERT_LIBRARIES enabled globally !!!)".red()
            }
            .bold()
        );
        println!(
            "{:<34} {}",
            "amfid: _restrictedRequirement",
            if amfid.restricted_requirement()? != 0 {
                "Set".green()
            } else {
                "Not set".red()
            }
            .bold()
        );
    } else {
        println!(
            "\n{}",
            "(rerun as root to read amfid's live state)".dimmed()
        );
    }
    Ok(())
}

pub fn hash(path: &Path) -> anyhow::Result<()> {
    for h in codesign::cdhashes(path)? {
        println!("{h}");
    }
    Ok(())
}

/// Classify a path and build its cdhash clauses.
fn describe(path: &Path) -> anyhow::Result<config::Entry> {
    if !path.exists() {
        anyhow::bail!("no such path: {}", path.display());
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
        kind: if is_bundle {
            EntryKind::Bundle
        } else {
            EntryKind::File
        },
        path: Some(path.display().to_string()),
        resolved: Some(resolved.display().to_string()),
        added: Some(Utc::now()),
    })
}

/// The CFBundleIdentifier of a bundle, if it has one.
fn bundle_id(bundle: &Path) -> Option<String> {
    for rel in ["Contents/Info.plist", "Info.plist"] {
        let info: PathBuf = bundle.join(rel);
        if let Ok(dict) = plist::from_file::<&PathBuf, plist::Dictionary>(&info)
            && let Some(plist::Value::String(id)) = dict.get("CFBundleIdentifier")
        {
            return Some(id.to_string());
        }
    }
    None
}

/// Whether the policy daemon is loaded in launchd.
fn daemon_loaded() -> bool {
    std::process::Command::new("/bin/launchctl")
        .args(["print", "system/dev.andre4ik3.amfi"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn yes_no(b: bool) -> ColoredString {
    if b { "Yes".green() } else { "No".red() }.bold()
}
