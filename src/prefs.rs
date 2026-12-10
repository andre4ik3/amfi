//! Apple's code-requirements preference file — the on-disk half of the policy.
//! amfid reads it (gated on the byte we set in its heap) and takes two keys:
//! `Entitlements` (the requirement that replaces `_restrictedRequirement`) and
//! `AllowUnsafeDynamicLinking`, which we pin to false. Setting `Entitlements`
//! alone would flip unsafe linking on and unrestrict every process, so the
//! explicit key is load-bearing. `ManagedBy` marks the file as ours.

use crate::cf::{self, Val};
use crate::sys::utimes;
use crate::util;
use std::ffi::CStr;
use std::fs;
use std::path::Path;

pub const PREFS_PATH: &str = "/Library/Preferences/com.apple.security.coderequirements.plist";
pub const C_PREFS_PATH: &CStr = c"/Library/Preferences/com.apple.security.coderequirements.plist";
/// Value of the `ManagedBy` key marking the file as owned by this tool.
pub const MANAGED_BY: &str = "dev.andre4ik3.amfi";

/// The tool that owns the preference file, or `None` if it does not exist.
pub fn owner() -> anyhow::Result<Option<String>> {
    let path = Path::new(PREFS_PATH);
    if !path.exists() {
        return Ok(None);
    }
    let bytes = fs::read(path)?;
    let val = cf::plist_from_bytes(&bytes)
        .ok_or_else(|| anyhow::anyhow!("{PREFS_PATH}: not a readable plist"))?;
    Ok(val
        .as_dict()
        .and_then(|d| d.get("ManagedBy"))
        .and_then(Val::as_str)
        .map(str::to_string))
}

/// Atomically write the preference file with the given requirement.
pub fn write(requirement: &str) -> anyhow::Result<()> {
    let dict = Val::dict([
        ("ManagedBy", MANAGED_BY.into()),
        ("Entitlements", requirement.into()),
        ("AllowUnsafeDynamicLinking", false.into()),
    ]);
    let xml = cf::plist_to_xml(&dict)
        .ok_or_else(|| anyhow::anyhow!("cannot serialize the preference plist"))?;
    util::write_atomic(Path::new(PREFS_PATH), &xml, 0o644)
}

/// Touch the file so launchd's watch pokes amfid to reload it.
pub fn trigger_reload() -> anyhow::Result<()> {
    anyhow::ensure!(
        unsafe { utimes(C_PREFS_PATH.as_ptr(), std::ptr::null()) } == 0,
        "cannot touch {C_PREFS_PATH:?}"
    );
    Ok(())
}
