use crate::apply::{IfStuck, apply};
use crate::codesign::{CdHash, CsRequirement, cdhashes};
use crate::config::{Configuration, EntryKind};
use crate::{config, sys};
use anyhow::Context;
use chrono::Utc;
use clap::{Args, Parser, Subcommand};
use clap_complete::Shell;
use colored::Colorize;
use std::path::{Path, PathBuf};
use std::str::FromStr;

#[derive(Parser)]
#[command(name = "amfi", version, about = "AMFI Exceptions Tool")]
pub struct Cli {
    #[command(subcommand)]
    pub cmd: Cmd,
}

#[derive(Subcommand)]
enum AllowCmd {
    /// Add a path (an executable or a bundle), automatically computing its cdhashes
    Path {
        /// The path of the executable or bundle to add
        path: PathBuf,
    },
    /// Add a Developer ID team identifier
    Team {
        /// The Developer ID team identifier to add
        identifier: String,
    },
    /// Add a raw code directory hash
    Hash {
        /// The raw code directory hash to add
        hash: CdHash,
    },
    /// Add a raw requirement
    Requirement {
        /// The raw requirement to add
        requirement: CsRequirement,
        /// An optional name to better identify this requirement.
        name: Option<String>,
    },
}

#[derive(Args)]
pub struct AllowArgs {
    #[command(subcommand)]
    cmd: Option<AllowCmd>,

    #[arg(required = true)]
    path: Option<PathBuf>,
}

impl AllowArgs {
    fn resolve(self) -> AllowCmd {
        self.cmd.unwrap_or_else(|| AllowCmd::Path {
            path: self.path.unwrap(),
        })
    }
}

#[derive(Subcommand)]
pub enum Cmd {
    /// Allowlist a bundle's main executable, a Mach-O file, a cdhash, or a rule
    #[command(args_conflicts_with_subcommands = true, subcommand_negates_reqs = true)]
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
    /// Generate shell completions
    #[command(hide = true)]
    Completions {
        /// The shell to generate completions for
        shell: Shell,
    },
}

fn require_root(action: &str) -> anyhow::Result<()> {
    if !sys::is_root() {
        anyhow::bail!("`amfi {action}` needs root; run it with sudo");
    }
    Ok(())
}

/// `amfi allow …` — add an entry (a cdhash, a raw requirement clause, or a
/// team/identifier rule) and make amfid adopt it.
pub fn allow(a: AllowArgs) -> anyhow::Result<()> {
    require_root("allow")?;
    let now = Some(Utc::now());
    let entry = match a.resolve() {
        AllowCmd::Path { path } => {
            anyhow::ensure!(path.exists(), "no such path: {}", path.display());
            let resolved = std::fs::canonicalize(&path).context("while resolving path")?;
            let is_bundle = resolved.is_dir();

            let clauses = cdhashes(&resolved)?
                .into_iter()
                .map(CsRequirement::from)
                .collect();

            let name = bundle_id(&resolved)
                .or_else(|| {
                    resolved
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                })
                .unwrap_or_else(|| resolved.display().to_string());
            config::Entry {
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
            }
        }
        AllowCmd::Team { identifier } => {
            let clause =
                format!("anchor apple generic and certificate leaf[subject.OU] = \"{identifier}\"");
            config::Entry {
                clauses: [CsRequirement::from_str(&clause)?].into_iter().collect(),
                name: identifier.to_string(),
                kind: EntryKind::Team,
                path: None,
                resolved: None,
                added: now,
            }
        }
        AllowCmd::Hash { hash } => config::Entry {
            name: hash.to_string(),
            clauses: [CsRequirement::from(hash)].into_iter().collect(),
            kind: EntryKind::Hash,
            path: None,
            resolved: None,
            added: now,
        },
        AllowCmd::Requirement { name, requirement } => config::Entry {
            clauses: [requirement.clone()].into_iter().collect(),
            name: name.unwrap_or_else(|| requirement.hash()),
            kind: EntryKind::Requirement,
            path: None,
            resolved: None,
            added: now,
        },
    };
    let mut config = Configuration::load();
    let exceptions = config.own();
    exceptions.entries.retain(|e| {
        e.name != entry.name && !(entry.resolved.is_some() && e.resolved == entry.resolved)
    });
    exceptions.entries.push(entry.clone());
    exceptions.entries.sort_by(|a, b| a.name.cmp(&b.name));
    config::save_own(exceptions)?;
    apply(config, IfStuck::Restart)?;
    let n = entry.clauses.len();
    println!(
        "✓ Allowed {} ({} clause{})",
        entry.name.purple().bold(),
        n,
        if n == 1 { "" } else { "s" },
    );
    Ok(())
}

/// `amfi remove <name | path | cdhash>`
pub fn remove(key: &str) -> anyhow::Result<()> {
    require_root("remove")?;
    let mut config = Configuration::load();
    let exceptions = config.own();
    let found = exceptions
        .entries
        .iter()
        .find(|e| {
            e.name == key
                || e.resolved.as_deref() == Some(key)
                || e.path.as_deref() == Some(key)
                || e.clauses.iter().any(|c| c.to_string() == key)
        })
        .map(|e| e.name.clone());
    if let Some(ref name) = found {
        exceptions.entries.retain(|e| &e.name != name);
        config::save_own(exceptions)?;
    }
    match found {
        None => anyhow::bail!("no amfi entry matches {key:?}"),
        Some(name) => {
            apply(config, IfStuck::Restart)?;
            println!("✓ Removed {}", name.purple().bold());
            Ok(())
        }
    }
}

/// `amfi list`
pub fn list() -> anyhow::Result<()> {
    let config = Configuration::load();
    for (entity, exceptions) in config.entries() {
        println!("{}", entity.blue().bold());
        if exceptions.requirements.is_empty() {
            println!("  {}", "(no entries)".dimmed());
            continue;
        }
        for requirement in &exceptions.requirements {
            println!("  {}", requirement.to_string().green().bold());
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
        let b = amfid.is_running_internal_build()? == 1;
        println!(
            "{:<34} {}",
            "amfid: _isRunningInternalBuild",
            if b { "Yes".green() } else { "No".red() }.bold()
        );
        println!(
            "{:<34} {}",
            "amfid: _allowUnsafeDynamicLinking",
            if amfid.allow_unsafe_dynamic_linking()? == 0 {
                "No".green()
            } else {
                "Yes (!!! DYLD_INSERT_LIBRARIES enabled globally !!!)".red()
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
    for h in cdhashes(path).context("while computing code directory hashes")? {
        println!("{h}");
    }
    Ok(())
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
