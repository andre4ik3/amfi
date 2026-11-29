//! Apple's code-requirements preference file — the on-disk half of the policy.
//! amfid reads it (gated on the byte we set in its heap) and takes two keys:
//! `Entitlements` (the requirement that replaces `_restrictedRequirement`) and
//! `AllowUnsafeDynamicLinking`, which we pin to false. Setting `Entitlements`
//! alone would flip unsafe linking on and unrestrict every process, so the
//! explicit key is load-bearing. `ManagedBy` marks the file as ours.

use crate::cf::{self, Val};
use crate::err::Result;
use crate::sys::{cstr, utimes};
use crate::{bail, ensure};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

pub const PREFS_PATH: &str = "/Library/Preferences/com.apple.security.coderequirements.plist";
/// Value of the `ManagedBy` key marking the file as owned by this tool.
pub const MANAGED_BY: &str = "dev.andre4ik3.amfi";

/// The tool that owns the preference file, or `None` if it does not exist.
pub fn owner() -> Result<Option<String>> {
    let path = Path::new(PREFS_PATH);
    if !path.exists() {
        return Ok(None);
    }
    let bytes = fs::read(path)?;
    let val = cf::plist_from_bytes(&bytes)
        .ok_or_else(|| crate::err::Error(format!("{PREFS_PATH}: not a readable plist")))?;
    Ok(val
        .as_dict()
        .and_then(|d| d.get("ManagedBy"))
        .and_then(Val::as_str)
        .map(str::to_string))
}

/// Refuse to touch the file if another tool owns it.
pub fn ensure_ours_or_absent() -> Result<()> {
    match owner()? {
        None => Ok(()),
        Some(ref m) if m == MANAGED_BY => Ok(()),
        Some(other) => bail!(
            "{PREFS_PATH} is managed by {other:?}, not this tool; refusing to replace it.\n\
             remove that tool's service first, then install amfi on a clean slate."
        ),
    }
}

/// Atomically write the preference file with the given requirement.
pub fn write(requirement: &str) -> Result<()> {
    let mut dict = BTreeMap::new();
    dict.insert("ManagedBy".to_string(), Val::Str(MANAGED_BY.to_string()));
    dict.insert("Entitlements".to_string(), Val::Str(requirement.to_string()));
    dict.insert("AllowUnsafeDynamicLinking".to_string(), Val::Bool(false));
    let xml = cf::plist_to_xml(&Val::Dict(dict))
        .ok_or_else(|| crate::err::Error("cannot serialize the preference plist".into()))?;

    let path = Path::new(PREFS_PATH);
    let tmp = path.with_extension(format!("plist.amfi.{}", std::process::id()));
    let result = (|| -> Result<()> {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(&xml)?;
        f.flush()?;
        f.sync_all()?;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o644))?;
        std::os::unix::fs::chown(&tmp, Some(0), Some(0))?;
        fs::rename(&tmp, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// Remove the preference file if we own it (or it is absent).
pub fn remove() -> Result<()> {
    ensure_ours_or_absent()?;
    match fs::remove_file(PREFS_PATH) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// Touch the file so launchd's watch pokes amfid to reload it.
pub fn trigger_reload() -> Result<()> {
    let c = cstr(PREFS_PATH);
    ensure!(unsafe { utimes(c.as_ptr(), std::ptr::null()) } == 0, "cannot touch {PREFS_PATH}");
    Ok(())
}
