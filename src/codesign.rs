//! Code-signing surface, via the Security framework: extract a path's cdhashes,
//! read amfid's stock restricted requirement, and compile the combined
//! requirement (which also rejects any injection through a crafted hash).

use crate::err::Result;
use crate::sys::{cstr, dlopen, id, msg_send0, objc_getClass, sel_registerName, RTLD_NOW};
use crate::{bail, ensure};
use std::ffi::{c_void, CStr, CString};
use std::path::Path;

type CFTypeRef = *const c_void;
type CFStringRef = *const c_void;
type CFURLRef = *const c_void;
type CFArrayRef = *const c_void;
type CFDataRef = *const c_void;
type CFDictionaryRef = *const c_void;
type CFIndex = isize;
type OSStatus = i32;
type SecStaticCodeRef = *const c_void;
type SecRequirementRef = *const c_void;

const UTF8: u32 = 0x0800_0100;
const DEFAULT: u32 = 0; // kSecCSDefaultFlags
const SIGNING_INFORMATION: u32 = 1 << 1; // kSecCSSigningInformation
const FRAMEWORK: &str =
    "/System/Library/PrivateFrameworks/AppleMobileFileIntegrity.framework/AppleMobileFileIntegrity";

extern "C" {
    fn CFRelease(cf: CFTypeRef);
    fn CFArrayGetCount(a: CFArrayRef) -> CFIndex;
    fn CFArrayGetValueAtIndex(a: CFArrayRef, i: CFIndex) -> CFTypeRef;
    fn CFDataGetLength(d: CFDataRef) -> CFIndex;
    fn CFDataGetBytePtr(d: CFDataRef) -> *const u8;
    fn CFDictionaryGetValue(d: CFDictionaryRef, key: *const c_void) -> *const c_void;
    fn CFStringCreateWithCString(alloc: *const c_void, s: *const i8, enc: u32) -> CFStringRef;
    fn CFStringGetLength(s: CFStringRef) -> CFIndex;
    fn CFStringGetCString(s: CFStringRef, buf: *mut i8, size: CFIndex, enc: u32) -> bool;
    fn CFURLCreateFromFileSystemRepresentation(
        alloc: *const c_void,
        buf: *const u8,
        len: CFIndex,
        is_dir: bool,
    ) -> CFURLRef;

    static kSecCodeInfoCdHashes: CFStringRef;
    fn SecStaticCodeCreateWithPath(
        url: CFURLRef,
        flags: u32,
        out: *mut SecStaticCodeRef,
    ) -> OSStatus;
    fn SecStaticCodeCheckValidity(
        code: SecStaticCodeRef,
        flags: u32,
        req: SecRequirementRef,
    ) -> OSStatus;
    fn SecCodeCopySigningInformation(
        code: SecStaticCodeRef,
        flags: u32,
        out: *mut CFDictionaryRef,
    ) -> OSStatus;
    fn SecRequirementCreateWithString(
        text: CFStringRef,
        flags: u32,
        out: *mut SecRequirementRef,
    ) -> OSStatus;
    fn SecRequirementCopyString(
        req: SecRequirementRef,
        flags: u32,
        out: *mut CFStringRef,
    ) -> OSStatus;
}

unsafe fn cfstring_to_string(s: CFStringRef) -> Option<String> {
    if s.is_null() {
        return None;
    }
    let cap = CFStringGetLength(s) * 4 + 16;
    let mut buf = vec![0i8; cap as usize];
    if CFStringGetCString(s, buf.as_mut_ptr(), cap, UTF8) {
        Some(CStr::from_ptr(buf.as_ptr()).to_string_lossy().into_owned())
    } else {
        None
    }
}

/// The cdhashes of a signed path (a Mach-O file, or a bundle's main executable),
/// as lowercase 40-hex strings. Rejects unsigned or tampered code.
pub fn cdhashes(path: &Path) -> Result<Vec<String>> {
    let bytes = path.as_os_str().as_encoded_bytes();
    let is_dir = path.is_dir();
    unsafe {
        let url = CFURLCreateFromFileSystemRepresentation(
            std::ptr::null(),
            bytes.as_ptr(),
            bytes.len() as CFIndex,
            is_dir,
        );
        ensure!(!url.is_null(), "cannot form a URL for {}", path.display());

        let mut code: SecStaticCodeRef = std::ptr::null();
        let st = SecStaticCodeCreateWithPath(url, DEFAULT, &mut code);
        CFRelease(url);
        ensure!(
            st == 0 && !code.is_null(),
            "{}: not signed code ({st})",
            path.display()
        );

        let st = SecStaticCodeCheckValidity(code, DEFAULT, std::ptr::null());
        if st != 0 {
            CFRelease(code);
            bail!("{}: signature invalid or unsigned ({st})", path.display());
        }

        let mut info: CFDictionaryRef = std::ptr::null();
        let st = SecCodeCopySigningInformation(code, SIGNING_INFORMATION, &mut info);
        if st != 0 || info.is_null() {
            CFRelease(code);
            bail!("{}: cannot read signing information ({st})", path.display());
        }

        let hashes = CFDictionaryGetValue(info, kSecCodeInfoCdHashes) as CFArrayRef;
        let mut out = Vec::new();
        if !hashes.is_null() {
            for i in 0..CFArrayGetCount(hashes) {
                let d = CFArrayGetValueAtIndex(hashes, i) as CFDataRef;
                if d.is_null() || CFDataGetLength(d) != 20 {
                    continue;
                }
                let p = CFDataGetBytePtr(d);
                let mut hex = String::with_capacity(40);
                for j in 0..20 {
                    hex.push_str(&format!("{:02x}", *p.add(j)));
                }
                out.push(hex);
            }
        }
        CFRelease(info);
        CFRelease(code);
        ensure!(!out.is_empty(), "{}: code has no cdhash", path.display());
        out.sort();
        out.dedup();
        Ok(out)
    }
}

/// amfid's stock restricted requirement, read live from this process's own
/// singleton rather than hardcoded (it changes with the OS).
pub fn stock_requirement() -> Result<String> {
    unsafe {
        ensure!(
            !dlopen(cstr(FRAMEWORK).as_ptr(), RTLD_NOW).is_null(),
            "dlopen AMFI failed"
        );
        let cls = objc_getClass(cstr("AMFIRequirementsManager").as_ptr());
        ensure!(!cls.is_null(), "AMFIRequirementsManager not found");
        let mgr = msg_send0(cls as id, sel_registerName(cstr("sharedManager").as_ptr()));
        ensure!(!mgr.is_null(), "sharedManager returned nil");
        let req = msg_send0(
            mgr,
            sel_registerName(cstr("restrictedRequirement").as_ptr()),
        ) as SecRequirementRef;
        ensure!(
            !req.is_null(),
            "no stock restricted requirement — unsupported macOS build"
        );
        let mut s: CFStringRef = std::ptr::null();
        let st = SecRequirementCopyString(req, DEFAULT, &mut s);
        ensure!(st == 0, "cannot read stock requirement ({st})");
        let out = cfstring_to_string(s);
        CFRelease(s);
        out.ok_or_else(|| crate::err::Error("stock requirement is not UTF-8".into()))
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
    unsafe {
        let c = CString::new(requirement)
            .map_err(|_| crate::err::Error("NUL in requirement".into()))?;
        let cf = CFStringCreateWithCString(std::ptr::null(), c.as_ptr(), UTF8);
        ensure!(!cf.is_null(), "cannot form requirement string");
        let mut parsed: SecRequirementRef = std::ptr::null();
        let st = SecRequirementCreateWithString(cf, DEFAULT, &mut parsed);
        CFRelease(cf);
        ensure!(st == 0, "requirement clause does not compile ({st})");
        CFRelease(parsed);
    }
    Ok(())
}

/// The cdhash clauses for a signed path (bundle main executable or Mach-O file).
pub fn cdhash_clauses(path: &std::path::Path) -> Result<Vec<String>> {
    Ok(cdhashes(path)?.iter().map(|h| format!("cdhash H\"{h}\"")).collect())
}
