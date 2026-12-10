//! The allowlist as a drop-in directory, `/Library/AMFI/Exceptions/*.plist` — each
//! file a list of code-requirement clauses that get OR'd into amfid's restricted
//! requirement. amfi's own entries live in `amfi.plist`; other packages drop
//! their own files (the `launchd`/`paths.d` model). The daemon reads the clauses
//! from every file; the CLI manages only `amfi.plist`.
//!
//! Files must be root-owned and not writable by others — that is the privilege
//! gate, same as `/Library/LaunchDaemons`.

use crate::amfid::CS_DEFAULT_REQUIREMENT;
use crate::codesign::CsRequirement;
use anyhow::Context;
use atomicwrites::{AllowOverwrite, AtomicFile};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::CStr;
use std::fs;
use std::fs::OpenOptions;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::str::FromStr;

const DIR: &str = "/Library/AMFI/Exceptions";
pub const C_DIR: &CStr = c"/Library/AMFI/Exceptions";
pub const OWN_KEY: &str = "dev.andre4ik3.amfi";
const OWN: &str = "/Library/AMFI/Exceptions/dev.andre4ik3.amfi.plist";

#[derive(Clone, Serialize, Deserialize, Debug)]
#[serde(rename_all = "PascalCase")]
pub enum EntryKind {
    Bundle,
    File,
    Hash,
    Team,
    Requirement,
}

/// An entry amfi's CLI manages (its metadata, for `list`/`remove`).
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Entry {
    pub name: String,
    pub clauses: BTreeSet<CsRequirement>,
    pub kind: EntryKind,
    pub path: Option<String>,
    pub resolved: Option<String>,
    pub added: Option<DateTime<Utc>>,
}

/// A drop-in exceptions file
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Exceptions {
    /// The actual list of requirements, just a list of strings.
    #[serde(default)]
    pub requirements: BTreeSet<CsRequirement>,

    /// Private metadata only! Not to be trusted, necessarily! Not to be used by 3rd parties, either
    #[serde(default)]
    pub entries: Vec<Entry>,
}

#[derive(Default)]
pub struct Configuration(BTreeMap<String, Exceptions>);

impl Configuration {
    pub fn load() -> Self {
        let Ok(dir) = fs::read_dir(DIR) else {
            return Default::default();
        };
        let mut entries = BTreeMap::new();
        for file in dir.flatten() {
            let path = file.path();

            if path.extension().and_then(|s| s.to_str()) != Some("plist") {
                continue;
            }

            let Some(stem) = file
                .file_name()
                .to_string_lossy()
                .strip_suffix(".plist")
                .map(|s| s.to_string())
            else {
                log::warn!(
                    "file has non-UTF-8 name (???), skipping: {}",
                    path.display()
                );
                continue;
            };

            if !secure_file(&path) {
                log::warn!("file is insecure, skipping: {}", path.display());
                continue;
            }

            let Ok(contents) = plist::from_file(&path) else {
                log::warn!("failed to read/parse file, skipping: {}", path.display());
                continue;
            };

            entries.insert(stem, contents);
        }
        Self(entries)
    }

    pub fn entries(&self) -> &BTreeMap<String, Exceptions> {
        &self.0
    }

    /// Returns a single requirement encompassing all requirements from every file loaded in the
    /// configuration, as well as Apple's stock requirement.
    pub fn requirements(&self) -> anyhow::Result<CsRequirement> {
        let mut text = format!("({})", CS_DEFAULT_REQUIREMENT.as_str());
        for clause in self.0.values().flat_map(|e| &e.requirements) {
            text.push_str(" or (");
            text.push_str(&clause.to_string());
            text.push(')');
        }
        CsRequirement::from_str(&text)
    }

    /// Gets our own exceptions.
    pub fn own(&mut self) -> &mut Exceptions {
        self.0.entry(OWN_KEY.to_string()).or_default()
    }
}

/// Ensure the drop-in directory exists, root-owned and not writable by others.
pub fn ensure_dir() -> anyhow::Result<()> {
    let dir = Path::new(DIR);
    if !dir.exists() {
        fs::create_dir_all(dir)?;
        fs::set_permissions(dir, std::os::unix::fs::PermissionsExt::from_mode(0o755))?;
        std::os::unix::fs::chown(dir, Some(0), Some(0))?;
    }
    Ok(())
}

// TODO: this taking a &mut is kinda ass
pub fn save_own(exceptions: &mut Exceptions) -> anyhow::Result<()> {
    ensure_dir()?;

    exceptions.requirements = exceptions
        .entries
        .iter()
        .flat_map(|e| e.clauses.clone())
        .collect();

    let mut options = OpenOptions::new();
    options.write(true).create_new(true).mode(0o644);

    AtomicFile::new(OWN, AllowOverwrite)
        .write_with_options(|f| plist::to_writer_xml(f, &exceptions), options)
        .context("while saving file")?;

    Ok(())
}

fn secure_file(path: &Path) -> bool {
    match fs::symlink_metadata(path) {
        Ok(m) => m.is_file() && m.uid() == 0 && m.mode() & 0o022 == 0,
        Err(_) => false,
    }
}
