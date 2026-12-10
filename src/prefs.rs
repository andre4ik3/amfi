//! Management for the code requirements file amfid reads with the internal build bit flipped.

use crate::codesign::CsRequirement;
use anyhow::Context;
use atomicwrites::{AllowOverwrite, AtomicFile};
use plist::plist;
use std::borrow::Borrow;
use std::ffi::CStr;
use std::fs::OpenOptions;
use std::os::unix::fs::OpenOptionsExt;

const PREFS_PATH: &str = "/Library/Preferences/com.apple.security.coderequirements.plist";
const C_PREFS_PATH: &CStr = c"/Library/Preferences/com.apple.security.coderequirements.plist";

/// Atomically write the preference file with the given requirement.
pub fn write(requirement: impl Borrow<CsRequirement>) -> anyhow::Result<()> {
    let dict = plist!({
        "Entitlements": requirement.borrow().to_string(),
        "AllowUnsafeDynamicLinking": false,
    });

    let mut options = OpenOptions::new();
    options.write(true).create_new(true).mode(0o644);

    AtomicFile::new(PREFS_PATH, AllowOverwrite)
        .write_with_options(|f| plist::to_writer_xml(f, &dict), options)
        .context("while saving file")?;

    Ok(())
}

/// Touch the file so launchd's watch pokes amfid to reload it.
pub fn trigger_reload() -> anyhow::Result<()> {
    anyhow::ensure!(
        unsafe { libc::utimes(C_PREFS_PATH.as_ptr(), std::ptr::null()) } == 0,
        "cannot touch {C_PREFS_PATH:?}"
    );
    Ok(())
}
