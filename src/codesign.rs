//! Code-signing surface, via the Security framework: extract a path's cdhashes,
//! read amfid's stock restricted requirement, and compile the combined
//! requirement (which also rejects any injection through a crafted hash). The
//! SecStaticCode/SecRequirement objects come from the `security-framework`
//! crate; three symbols it does not bind (signing-info extraction and the
//! requirement-to-string call) are declared below.

use anyhow::Context;
use core_foundation::array::CFArray;
use core_foundation::base::{CFType, TCFType};
use core_foundation::data::{CFData, CFDataRef};
use core_foundation::dictionary::CFDictionary;
use core_foundation::string::CFString;
use core_foundation::url::CFURL;
use core_foundation_sys::base::OSStatus;
use core_foundation_sys::dictionary::CFDictionaryRef;
use core_foundation_sys::string::CFStringRef;
use hex::{FromHex, ToHex};
use objc2::encode::{Encoding, RefEncode};
use security_framework::os::macos::code_signing::{Flags, SecRequirement, SecStaticCode};
use security_framework_sys::base::errSecSuccess;
use security_framework_sys::code_signing::{
    SecRequirementRef, SecStaticCodeCheckValidity, SecStaticCodeRef,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt::Formatter;
use std::path::Path;
use std::str::FromStr;
use std::{fmt, ptr};

/// The opaque `struct __SecRequirement` that `-restrictedRequirement` returns,
/// modeled only so objc2 can verify the message's return encoding
/// (`^{__SecRequirement=}`); the value is used as a `SecRequirementRef`.
pub(crate) struct SecRequirementStruct;
unsafe impl RefEncode for SecRequirementStruct {
    const ENCODING_REF: Encoding = Encoding::Pointer(&Encoding::Struct("__SecRequirement", &[]));
}

/// `kSecCSSigningInformation` — ask for the cdhashes in the signing-info dict.
const SIGNING_INFORMATION: u32 = 1 << 1;

// Not bound by security-framework-sys; declared here against the Security
// framework it already links.
unsafe extern "C" {
    static kSecCodeInfoCdHashes: CFStringRef;
    fn SecCodeCopySigningInformation(
        code: SecStaticCodeRef,
        flags: u32,
        out: *mut CFDictionaryRef,
    ) -> OSStatus;
    pub(crate) fn SecRequirementCopyString(
        req: SecRequirementRef,
        flags: u32,
        out: *mut CFStringRef,
    ) -> OSStatus;
}

/// Represents a [code directory hash][1], in the short (truncated) format
///
/// [1]: https://developer.apple.com/documentation/technotes/tn3126-inside-code-signing-hashes#Code-directory
#[derive(Clone, PartialOrd, Ord, PartialEq, Eq)]
pub struct CdHash([u8; 20]);

impl fmt::Display for CdHash {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0.encode_hex::<String>())?;
        Ok(())
    }
}

impl FromStr for CdHash {
    type Err = hex::FromHexError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(Self(<[u8; 20]>::from_hex(s)?))
    }
}

/// The cdhashes of a signed path (a Mach-O file, or a bundle's main executable),
/// as lowercase 40-hex strings. Rejects unsigned or tampered code.
pub fn cdhashes(path: &Path) -> anyhow::Result<BTreeSet<CdHash>> {
    let url = CFURL::from_path(path, path.is_dir())
        .ok_or_else(|| anyhow::anyhow!("cannot form a URL for {}", path.display()))?;
    let code = SecStaticCode::from_path(&url, Flags::NONE).context("not signed code")?;

    // A null requirement just proves the signature is valid and untampered.
    let st = unsafe { SecStaticCodeCheckValidity(code.as_concrete_TypeRef(), 0, ptr::null_mut()) };
    anyhow::ensure!(st == 0, "signature invalid or unsigned ({st})",);

    let mut info: CFDictionaryRef = ptr::null();
    let st = unsafe {
        SecCodeCopySigningInformation(code.as_concrete_TypeRef(), SIGNING_INFORMATION, &mut info)
    };
    anyhow::ensure!(
        st == 0 && !info.is_null(),
        "failed to read signing information ({st})",
    );
    let info: CFDictionary<CFType, CFType> = unsafe { CFDictionary::wrap_under_create_rule(info) };

    let key = unsafe { CFString::wrap_under_get_rule(kSecCodeInfoCdHashes) }.as_CFType();
    let mut out = BTreeSet::new();
    if let Some(hashes) = info.find(&key).and_then(|v| v.downcast::<CFArray>()) {
        for item in hashes.get_all_values() {
            let data = unsafe { CFData::wrap_under_get_rule(item as CFDataRef) };
            let Ok(bytes) = data.bytes().try_into() else {
                continue;
            };
            out.insert(CdHash(bytes));
        }
    }
    anyhow::ensure!(!out.is_empty(), "code has no cdhash");
    Ok(out)
}

/// Represents a [code signing requirement][1].
///
/// [1]: https://developer.apple.com/library/archive/documentation/Security/Conceptual/CodeSigningGuide/RequirementLang/RequirementLang.html
#[derive(Clone, PartialOrd, Ord, PartialEq, Eq, Deserialize, Serialize)]
pub struct CsRequirement(String);

impl CsRequirement {
    /// Hashes the requirement for display/ID purposes
    pub fn hash(&self) -> String {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for b in self.0.bytes() {
            h ^= b as u64;
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
        format!("requirement-{h:016x}")
    }
}

impl FromStr for CsRequirement {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let req = SecRequirement::from_str(s)?;
        let mut result: CFStringRef = ptr::null();
        let status = unsafe { SecRequirementCopyString(req.as_concrete_TypeRef(), 0, &mut result) };
        anyhow::ensure!(
            status == errSecSuccess,
            "failed to serialize code requirement"
        );
        let result = unsafe { CFString::wrap_under_create_rule(result) };
        Ok(Self(result.to_string()))
    }
}

impl fmt::Display for CsRequirement {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl From<CdHash> for CsRequirement {
    fn from(value: CdHash) -> Self {
        Self(format!("cdhash H\"{}\"", value))
    }
}
