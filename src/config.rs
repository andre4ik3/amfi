//! The allowlist, stored as an ordinary system preference domain so `defaults`
//! and nix-darwin can also manage it. Two keys:
//!
//!   AllowedCDHashes = { <name> = [<hash>, ...] }   the only key the daemon reads
//!   Metadata        = { <name> = { Type, Path, Resolved, Added } }   CLI sidecar
//!
//! The daemon treats AllowedCDHashes as untrusted input and revalidates it, so a
//! hand- or nix-written entry needs no Metadata.

use crate::cf::{self, Val};
use crate::err::Result;
use std::collections::BTreeMap;

pub const DOMAIN: &str = "dev.andre4ik3.amfi";
/// The backing file of the domain; the daemon watches it for changes.
pub const FILE: &str = "/Library/Preferences/dev.andre4ik3.amfi.plist";
const ALLOWED: &str = "AllowedCDHashes";
const META: &str = "Metadata";

#[derive(Clone, Debug)]
pub struct Entry {
    pub name: String,
    pub hashes: Vec<String>,
    pub kind: String, // "bundle" | "file" | "hash"
    pub path: Option<String>,
    pub resolved: Option<String>,
    pub added: Option<f64>,
}

/// Every entry, assembled from both keys and sorted by name.
pub fn load() -> Vec<Entry> {
    let allowed = dict(cf::pref_get(DOMAIN, ALLOWED));
    let meta = dict(cf::pref_get(DOMAIN, META));
    let mut out = Vec::new();
    for (name, hv) in &allowed {
        let hashes: Vec<String> = hv
            .as_arr()
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        if hashes.is_empty() {
            continue;
        }
        let m = meta.get(name).and_then(Val::as_dict);
        out.push(Entry {
            name: name.clone(),
            hashes,
            kind: mstr(m, "Type").unwrap_or_else(|| "hash".into()),
            path: mstr(m, "Path"),
            resolved: mstr(m, "Resolved"),
            added: m.and_then(|m| m.get("Added")).and_then(|v| match v {
                Val::Date(d) => Some(*d),
                _ => None,
            }),
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

/// Every allowed cdhash, flattened — what the daemon compiles into the
/// requirement.
pub fn all_hashes(entries: &[Entry]) -> Vec<String> {
    let mut v: Vec<String> = entries
        .iter()
        .flat_map(|e| e.hashes.iter().cloned())
        .collect();
    v.sort();
    v.dedup();
    v
}

/// Insert or replace `entry`, also removing any existing entry that resolves to
/// the same path (so re-allowing a rebuilt bundle refreshes in place rather than
/// stacking).
pub fn upsert(entry: Entry) -> Result<()> {
    let mut entries = load();
    entries.retain(|e| {
        e.name != entry.name && !(entry.resolved.is_some() && e.resolved == entry.resolved)
    });
    entries.push(entry);
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    save(&entries)
}

/// Remove the entry matching `key` by name, resolved path, or contained hash.
/// Returns the removed entry's name, if any.
pub fn remove(key: &str) -> Result<Option<String>> {
    let mut entries = load();
    let found = entries
        .iter()
        .find(|e| {
            e.name == key
                || e.resolved.as_deref() == Some(key)
                || e.path.as_deref() == Some(key)
                || e.hashes.iter().any(|h| h == key)
        })
        .map(|e| e.name.clone());
    if let Some(ref name) = found {
        entries.retain(|e| &e.name != name);
        save(&entries)?;
    }
    Ok(found)
}

/// Ensure the backing file exists (writing an empty domain if not), so the
/// daemon has something to watch.
pub fn ensure_file() -> Result<()> {
    if std::path::Path::new(FILE).exists() {
        Ok(())
    } else {
        save(&load())
    }
}

fn save(entries: &[Entry]) -> Result<()> {
    let mut allowed = BTreeMap::new();
    let mut meta = BTreeMap::new();
    for e in entries {
        allowed.insert(
            e.name.clone(),
            Val::Arr(e.hashes.iter().cloned().map(Val::Str).collect()),
        );
        let mut m = BTreeMap::new();
        m.insert("Type".to_string(), Val::Str(e.kind.clone()));
        if let Some(p) = &e.path {
            m.insert("Path".to_string(), Val::Str(p.clone()));
        }
        if let Some(r) = &e.resolved {
            m.insert("Resolved".to_string(), Val::Str(r.clone()));
        }
        if let Some(a) = e.added {
            m.insert("Added".to_string(), Val::Date(a));
        }
        meta.insert(e.name.clone(), Val::Dict(m));
    }
    let ok = cf::pref_set(DOMAIN, ALLOWED, Some(&Val::Dict(allowed)))
        && cf::pref_set(DOMAIN, META, Some(&Val::Dict(meta)));
    if !ok {
        return Err(crate::err::Error(
            "could not write the config domain (need root for /Library/Preferences)".into(),
        ));
    }
    Ok(())
}

fn dict(v: Option<Val>) -> BTreeMap<String, Val> {
    match v {
        Some(Val::Dict(d)) => d,
        _ => BTreeMap::new(),
    }
}

fn mstr(m: Option<&BTreeMap<String, Val>>, key: &str) -> Option<String> {
    m.and_then(|m| m.get(key))
        .and_then(Val::as_str)
        .map(str::to_string)
}
