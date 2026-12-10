//! Apple's code-requirements preference file — the on-disk half of the policy.
//! amfid reads it (gated on the byte we set in its heap) and takes two keys:
//! `Entitlements` (the requirement that replaces `_restrictedRequirement`) and
//! `AllowUnsafeDynamicLinking`, which we pin to false. Setting `Entitlements`
//! alone would flip unsafe linking on and unrestrict every process, so the
//! explicit key is load-bearing. `ManagedBy` marks the file as ours.

use crate::cf::{self, Val};
use crate::sys::utimes;
use anyhow::Context;
use atomicwrites::{AllowOverwrite, AtomicFile};
use std::ffi::CStr;
use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;

pub const PREFS_PATH: &str = "/Library/Preferences/com.apple.security.coderequirements.plist";
pub const C_PREFS_PATH: &CStr = c"/Library/Preferences/com.apple.security.coderequirements.plist";

/// Atomically write the preference file with the given requirement.
pub fn write(requirement: &str) -> anyhow::Result<()> {
    let dict = Val::dict([
        ("Entitlements", requirement.into()),
        ("AllowUnsafeDynamicLinking", false.into()),
    ]);
    let xml = cf::plist_to_xml(&dict)
        .ok_or_else(|| anyhow::anyhow!("cannot serialize the preference plist"))?;

    let mut options = OpenOptions::new();
    options.write(true).create_new(true).mode(0o644);

    AtomicFile::new(PREFS_PATH, AllowOverwrite)
        .write_with_options(|f| f.write_all(&xml), options)
        .context("while saving file")?;

    Ok(())
}

/// Touch the file so launchd's watch pokes amfid to reload it.
pub fn trigger_reload() -> anyhow::Result<()> {
    anyhow::ensure!(
        unsafe { utimes(C_PREFS_PATH.as_ptr(), std::ptr::null()) } == 0,
        "cannot touch {C_PREFS_PATH:?}"
    );
    Ok(())
}
