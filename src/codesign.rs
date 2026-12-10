//! Code-signing surface, via the Security framework: extract a path's cdhashes,
//! read amfid's stock restricted requirement, and compile the combined
//! requirement (which also rejects any injection through a crafted hash). The
//! SecStaticCode/SecRequirement objects come from the `security-framework`
//! crate; three symbols it does not bind (signing-info extraction and the
//! requirement-to-string call) are declared below.

use crate::ensure;
use crate::err::Result;
use crate::sys::{cstr, dlopen, RTLD_NOW};
use core_foundation::array::CFArray;
use core_foundation::base::{CFType, TCFType};
use core_foundation::data::{CFData, CFDataRef};
use core_foundation::dictionary::CFDictionary;
use core_foundation::string::CFString;
use core_foundation::url::CFURL;
use core_foundation_sys::base::OSStatus;
use core_foundation_sys::dictionary::CFDictionaryRef;
use core_foundation_sys::string::CFStringRef;
use objc2::encode::{Encoding, RefEncode};
use objc2::msg_send;
use objc2::runtime::{AnyClass, AnyObject};
use security_framework::os::macos::code_signing::{Flags, SecRequirement, SecStaticCode};
use security_framework_sys::code_signing::{
    SecRequirementRef, SecStaticCodeCheckValidity, SecStaticCodeRef,
};
use std::path::Path;
use std::str::FromStr;

/// The opaque `struct __SecRequirement` that `-restrictedRequirement` returns,
/// modeled only so objc2 can verify the message's return encoding
/// (`^{__SecRequirement=}`); the value is used as a `SecRequirementRef`.
struct SecRequirementStruct;
unsafe impl RefEncode for SecRequirementStruct {
    const ENCODING_REF: Encoding = Encoding::Pointer(&Encoding::Struct("__SecRequirement", &[]));
}

const FRAMEWORK: &str =
    "/System/Library/PrivateFrameworks/AppleMobileFileIntegrity.framework/AppleMobileFileIntegrity";
/// `kSecCSSigningInformation` — ask for the cdhashes in the signing-info dict.
const SIGNING_INFORMATION: u32 = 1 << 1;

// Not bound by security-framework-sys; declared here against the Security
// framework it already links.
extern "C" {
    static kSecCodeInfoCdHashes: CFStringRef;
    fn SecCodeCopySigningInformation(
        code: SecStaticCodeRef,
        flags: u32,
        out: *mut CFDictionaryRef,
    ) -> OSStatus;
    fn SecRequirementCopyString(
        req: SecRequirementRef,
        flags: u32,
        out: *mut CFStringRef,
    ) -> OSStatus;
}

fn err(msg: String) -> crate::err::Error {
    crate::err::Error(msg)
}

/// The cdhashes of a signed path (a Mach-O file, or a bundle's main executable),
/// as lowercase 40-hex strings. Rejects unsigned or tampered code.
pub fn cdhashes(path: &Path) -> Result<Vec<String>> {
    let url = CFURL::from_path(path, path.is_dir())
        .ok_or_else(|| err(format!("cannot form a URL for {}", path.display())))?;
    let code = SecStaticCode::from_path(&url, Flags::NONE).map_err(|e| {
        err(format!(
            "{}: not signed code ({})",
            path.display(),
            e.code()
        ))
    })?;

    // A null requirement just proves the signature is valid and untampered.
    let st =
        unsafe { SecStaticCodeCheckValidity(code.as_concrete_TypeRef(), 0, std::ptr::null_mut()) };
    ensure!(
        st == 0,
        "{}: signature invalid or unsigned ({st})",
        path.display()
    );

    let mut info_ref: CFDictionaryRef = std::ptr::null();
    let st = unsafe {
        SecCodeCopySigningInformation(
            code.as_concrete_TypeRef(),
            SIGNING_INFORMATION,
            &mut info_ref,
        )
    };
    ensure!(
        st == 0 && !info_ref.is_null(),
        "{}: cannot read signing information ({st})",
        path.display()
    );
    let info: CFDictionary<CFType, CFType> =
        unsafe { CFDictionary::wrap_under_create_rule(info_ref) };

    let key = unsafe { CFString::wrap_under_get_rule(kSecCodeInfoCdHashes) }.as_CFType();
    let mut out = Vec::new();
    if let Some(hashes) = info.find(&key).and_then(|v| v.downcast::<CFArray>()) {
        for item in hashes.get_all_values() {
            let data = unsafe { CFData::wrap_under_get_rule(item as CFDataRef) };
            let bytes = data.bytes();
            if bytes.len() != 20 {
                continue;
            }
            let mut hex = String::with_capacity(40);
            for b in bytes {
                hex.push_str(&format!("{b:02x}"));
            }
            out.push(hex);
        }
    }
    ensure!(!out.is_empty(), "{}: code has no cdhash", path.display());
    out.sort();
    out.dedup();
    Ok(out)
}

/// amfid's stock restricted requirement, read live from this process's own
/// singleton rather than hardcoded (it changes with the OS).
pub fn stock_requirement() -> Result<String> {
    unsafe {
        ensure!(
            !dlopen(cstr(FRAMEWORK).as_ptr(), RTLD_NOW).is_null(),
            "dlopen AMFI failed"
        );
        let cls = AnyClass::get(c"AMFIRequirementsManager")
            .ok_or_else(|| err("AMFIRequirementsManager not found".into()))?;
        let mgr: *mut AnyObject = msg_send![cls, sharedManager];
        ensure!(!mgr.is_null(), "sharedManager returned nil");
        let req: *mut SecRequirementStruct = msg_send![mgr, restrictedRequirement];
        let req = req as SecRequirementRef;
        ensure!(
            !req.is_null(),
            "no stock restricted requirement — unsupported macOS build"
        );
        let mut s: CFStringRef = std::ptr::null();
        let st = SecRequirementCopyString(req, 0, &mut s);
        ensure!(
            st == 0 && !s.is_null(),
            "cannot read stock requirement ({st})"
        );
        Ok(CFString::wrap_under_create_rule(s).to_string())
    }
}

/// Build `(<stock>) or (clause) or (clause) …` from code-requirement clauses,
/// validating each clause compiles on its own (which also blocks injection) so
/// one bad clause from a drop-in file is skipped rather than breaking the whole
/// policy. The combined requirement is proven to compile before it is returned.
pub fn compile_requirement(stock: &str, clauses: &[String]) -> Result<String> {
    let mut text = format!("({stock})");
    for clause in clauses {
        let clause = clause.trim();
        if clause.is_empty() {
            continue;
        }
        let wrapped = format!("({clause})");
        if compiles(&wrapped).is_err() {
            eprintln!("amfi: skipping requirement clause that does not compile: {clause}");
            continue;
        }
        text.push_str(" or ");
        text.push_str(&wrapped);
    }
    compiles(&text)?;
    Ok(text)
}

/// Check that a requirement string compiles (the same parse amfid does).
pub fn compiles(requirement: &str) -> Result<()> {
    SecRequirement::from_str(requirement)
        .map(|_| ())
        .map_err(|e| {
            err(format!(
                "requirement clause does not compile ({})",
                e.code()
            ))
        })
}

/// The cdhash clauses for a signed path (bundle main executable or Mach-O file).
pub fn cdhash_clauses(path: &std::path::Path) -> Result<Vec<String>> {
    Ok(cdhashes(path)?
        .iter()
        .map(|h| format!("cdhash H\"{h}\""))
        .collect())
}
