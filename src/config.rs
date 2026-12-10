//! The allowlist as a drop-in directory, `/Library/AMFI/Exceptions/*.plist` — each
//! file a list of code-requirement clauses that get OR'd into amfid's restricted
//! requirement. amfi's own entries live in `amfi.plist`; other packages drop
//! their own files (the `launchd`/`paths.d` model). The daemon reads the clauses
//! from every file; the CLI manages only `amfi.plist`.
//!
//! Files must be root-owned and not writable by others — that is the privilege
//! gate, same as `/Library/LaunchDaemons`.

use crate::cf::{self, Val};
use anyhow::Context;
use atomicwrites::{AllowOverwrite, AtomicFile};
use std::collections::BTreeMap;
use std::ffi::CStr;
use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

pub const DIR: &str = "/Library/AMFI/Exceptions";
pub const C_DIR: &CStr = c"/Library/AMFI/Exceptions";
pub const OWN: &str = "/Library/AMFI/Exceptions/amfi.plist";

/// An entry amfi's CLI manages (its metadata, for `list`/`remove`).
#[derive(Clone)]
pub struct Entry {
    pub name: String,
    pub clauses: Vec<String>,
    pub kind: String, // bundle | file | hash | team | requirement
    pub path: Option<String>,
    pub resolved: Option<String>,
    pub added: Option<f64>,
}

/// Every clause from every entry file — what the daemon compiles. Files that are
/// not root-owned and non-writable by others are skipped (and reported).
pub fn all_clauses() -> Vec<String> {
    let mut out = Vec::new();
    let dir = match std::fs::read_dir(DIR) {
        Ok(d) => d,
        Err(_) => return out,
    };
    for e in dir.flatten() {
        let path = e.path();
        if path.extension().and_then(|s| s.to_str()) != Some("plist") {
            continue;
        }
        if !secure_file(&path) {
            log::warn!(
                "skipping entry file not owned by root or writable by others: {}",
                path.display()
            );
            continue;
        }
        out.extend(requirements_in(&path));
    }
    out
}

/// amfi's own managed entries (from `amfi.plist`).
pub fn load_own() -> Vec<Entry> {
    let Some(Val::Dict(root)) = read(Path::new(OWN)) else {
        return Vec::new();
    };
    let Some(Val::Dict(entries)) = root.get("Entries").cloned() else {
        return Vec::new();
    };
    let mut out: Vec<Entry> = entries
        .into_iter()
        .filter_map(|(name, v)| {
            let d = v.as_dict()?;
            let clauses = d
                .get("Clauses")
                .and_then(Val::as_arr)
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            Some(Entry {
                name,
                clauses,
                kind: mstr(d, "Type").unwrap_or_else(|| "requirement".into()),
                path: mstr(d, "Path"),
                resolved: mstr(d, "Resolved"),
                added: d.get("Added").and_then(|v| match v {
                    Val::Date(x) => Some(*x),
                    _ => None,
                }),
            })
        })
        .filter(|e| !e.clauses.is_empty())
        .collect();
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

/// Entry files other than amfi's own, with their clauses — for `list`.
pub fn third_party() -> Vec<(String, Vec<String>)> {
    let mut out = Vec::new();
    let dir = match std::fs::read_dir(DIR) {
        Ok(d) => d,
        Err(_) => return out,
    };
    for e in dir.flatten() {
        let path = e.path();
        if path.extension().and_then(|s| s.to_str()) != Some("plist") || path == Path::new(OWN) {
            continue;
        }
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let clauses = requirements_in(&path);
        if !clauses.is_empty() {
            out.push((name, clauses));
        }
    }
    out.sort();
    out
}

/// Insert or replace `entry`, also dropping any existing entry that resolves to
/// the same path (so re-allowing a rebuilt bundle refreshes in place).
pub fn upsert(entry: Entry) -> anyhow::Result<()> {
    let mut entries = load_own();
    entries.retain(|e| {
        e.name != entry.name && !(entry.resolved.is_some() && e.resolved == entry.resolved)
    });
    entries.push(entry);
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    save_own(&entries)
}

/// Remove the entry matching `key` by name, resolved path, or contained clause.
pub fn remove(key: &str) -> anyhow::Result<Option<String>> {
    let mut entries = load_own();
    let found = entries
        .iter()
        .find(|e| {
            e.name == key
                || e.resolved.as_deref() == Some(key)
                || e.path.as_deref() == Some(key)
                || e.clauses.iter().any(|c| c == key || c.contains(key))
        })
        .map(|e| e.name.clone());
    if let Some(ref name) = found {
        entries.retain(|e| &e.name != name);
        save_own(&entries)?;
    }
    Ok(found)
}

/// Ensure the drop-in directory exists, root-owned and not writable by others.
pub fn ensure_dir() -> anyhow::Result<()> {
    let dir = Path::new(DIR);
    if !dir.exists() {
        std::fs::create_dir_all(dir)?;
        std::fs::set_permissions(dir, std::os::unix::fs::PermissionsExt::from_mode(0o755))?;
        std::os::unix::fs::chown(dir, Some(0), Some(0))?;
    }
    Ok(())
}

fn save_own(entries: &[Entry]) -> anyhow::Result<()> {
    ensure_dir()?;
    let mut requirements = Vec::new();
    let mut meta = BTreeMap::new();
    for e in entries {
        for c in &e.clauses {
            requirements.push(Val::Str(c.clone()));
        }
        let mut d = BTreeMap::new();
        d.insert(
            "Clauses".to_string(),
            Val::Arr(e.clauses.iter().cloned().map(Val::Str).collect()),
        );
        d.insert("Type".to_string(), Val::Str(e.kind.clone()));
        if let Some(p) = &e.path {
            d.insert("Path".to_string(), Val::Str(p.clone()));
        }
        if let Some(r) = &e.resolved {
            d.insert("Resolved".to_string(), Val::Str(r.clone()));
        }
        if let Some(a) = e.added {
            d.insert("Added".to_string(), Val::Date(a));
        }
        meta.insert(e.name.clone(), Val::Dict(d));
    }
    let root = Val::dict([
        ("Requirements", Val::Arr(requirements)),
        ("Entries", Val::Dict(meta)),
    ]);

    let xml =
        cf::plist_to_xml(&root).ok_or_else(|| anyhow::anyhow!("cannot serialize amfi.plist"))?;

    let mut options = OpenOptions::new();
    options.write(true).create_new(true).mode(0o644);

    AtomicFile::new(OWN, AllowOverwrite)
        .write_with_options(|f| f.write_all(&xml), options)
        .context("while saving file")?;

    Ok(())
}

/// Read a plist file.
fn read(path: &Path) -> Option<Val> {
    cf::plist_from_bytes(&std::fs::read(path).ok()?)
}

/// The `Requirements` string array of an entry file.
fn requirements_in(path: &Path) -> Vec<String> {
    read(path)
        .as_ref()
        .and_then(Val::as_dict)
        .and_then(|d| d.get("Requirements"))
        .and_then(Val::as_arr)
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

fn secure_file(path: &Path) -> bool {
    match std::fs::symlink_metadata(path) {
        Ok(m) => m.is_file() && m.uid() == 0 && m.mode() & 0o022 == 0,
        Err(_) => false,
    }
}

fn mstr(d: &BTreeMap<String, Val>, key: &str) -> Option<String> {
    d.get(key).and_then(Val::as_str).map(str::to_string)
}
