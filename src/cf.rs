//! Minimal CoreFoundation marshaling: a plist value type that converts to and
//! from CF objects, and CFPreferences access so the config is an ordinary
//! `defaults` domain (manageable by nix-darwin and `defaults`).

#![allow(non_upper_case_globals)]

use std::collections::BTreeMap;
use std::ffi::{c_void, CStr};

pub type CFTypeRef = *const c_void;
type CFStringRef = *const c_void;
type CFIndex = isize;
type CFTypeID = usize;

const UTF8: u32 = 0x0800_0100;
/// Seconds between the Unix epoch and CFAbsoluteTime's 2001-01-01 epoch.
const CF_EPOCH: f64 = 978_307_200.0;

extern "C" {
    fn CFRetain(cf: CFTypeRef) -> CFTypeRef;
    fn CFRelease(cf: CFTypeRef);
    fn CFGetTypeID(cf: CFTypeRef) -> CFTypeID;

    fn CFStringCreateWithBytes(
        alloc: *const c_void,
        bytes: *const u8,
        len: CFIndex,
        enc: u32,
        external: bool,
    ) -> CFStringRef;
    fn CFStringGetLength(s: CFStringRef) -> CFIndex;
    fn CFStringGetCString(s: CFStringRef, buf: *mut i8, size: CFIndex, enc: u32) -> bool;
    fn CFStringGetTypeID() -> CFTypeID;

    fn CFArrayCreate(
        alloc: *const c_void,
        values: *const CFTypeRef,
        count: CFIndex,
        callbacks: *const c_void,
    ) -> CFTypeRef;
    fn CFArrayGetCount(a: CFTypeRef) -> CFIndex;
    fn CFArrayGetValueAtIndex(a: CFTypeRef, i: CFIndex) -> CFTypeRef;
    fn CFArrayGetTypeID() -> CFTypeID;

    fn CFDictionaryCreate(
        alloc: *const c_void,
        keys: *const CFTypeRef,
        values: *const CFTypeRef,
        count: CFIndex,
        key_cb: *const c_void,
        val_cb: *const c_void,
    ) -> CFTypeRef;
    fn CFDictionaryGetCount(d: CFTypeRef) -> CFIndex;
    fn CFDictionaryGetKeysAndValues(d: CFTypeRef, keys: *mut CFTypeRef, values: *mut CFTypeRef);
    fn CFDictionaryGetTypeID() -> CFTypeID;

    fn CFDateCreate(alloc: *const c_void, at: f64) -> CFTypeRef;
    fn CFDateGetAbsoluteTime(d: CFTypeRef) -> f64;
    fn CFDateGetTypeID() -> CFTypeID;

    static kCFBooleanTrue: CFTypeRef;
    static kCFBooleanFalse: CFTypeRef;
    fn CFBooleanGetValue(b: CFTypeRef) -> bool;
    fn CFBooleanGetTypeID() -> CFTypeID;

    fn CFDataCreate(alloc: *const c_void, bytes: *const u8, len: CFIndex) -> CFTypeRef;
    fn CFDataGetBytePtr(d: CFTypeRef) -> *const u8;
    fn CFDataGetLength(d: CFTypeRef) -> CFIndex;
    fn CFPropertyListCreateData(
        alloc: *const c_void,
        plist: CFTypeRef,
        format: CFIndex,
        options: usize,
        error: *mut CFTypeRef,
    ) -> CFTypeRef;
    fn CFPropertyListCreateWithData(
        alloc: *const c_void,
        data: CFTypeRef,
        options: usize,
        format: *mut CFIndex,
        error: *mut CFTypeRef,
    ) -> CFTypeRef;

    static kCFTypeArrayCallBacks: c_void;
    static kCFTypeDictionaryKeyCallBacks: c_void;
    static kCFTypeDictionaryValueCallBacks: c_void;

    fn CFPreferencesCopyValue(
        key: CFStringRef,
        app: CFStringRef,
        user: CFStringRef,
        host: CFStringRef,
    ) -> CFTypeRef;
    fn CFPreferencesSetValue(
        key: CFStringRef,
        value: CFTypeRef,
        app: CFStringRef,
        user: CFStringRef,
        host: CFStringRef,
    );
    fn CFPreferencesSynchronize(app: CFStringRef, user: CFStringRef, host: CFStringRef) -> bool;
    static kCFPreferencesAnyUser: CFStringRef;
    static kCFPreferencesAnyHost: CFStringRef;
}

/// A plist value, enough for our config: strings, arrays, dictionaries, dates.
#[derive(Clone, Debug, PartialEq)]
pub enum Val {
    Str(String),
    Bool(bool),
    Arr(Vec<Val>),
    Dict(BTreeMap<String, Val>),
    /// Seconds since the Unix epoch.
    Date(f64),
}

impl Val {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Val::Str(s) => Some(s),
            _ => None,
        }
    }
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Val::Bool(b) => Some(*b),
            _ => None,
        }
    }
    pub fn as_arr(&self) -> Option<&[Val]> {
        match self {
            Val::Arr(a) => Some(a),
            _ => None,
        }
    }
    pub fn as_dict(&self) -> Option<&BTreeMap<String, Val>> {
        match self {
            Val::Dict(d) => Some(d),
            _ => None,
        }
    }
}

unsafe fn cfstr(s: &str) -> CFStringRef {
    CFStringCreateWithBytes(std::ptr::null(), s.as_ptr(), s.len() as CFIndex, UTF8, false)
}

unsafe fn cfstr_to_string(s: CFStringRef) -> String {
    let cap = CFStringGetLength(s) * 4 + 16;
    let mut buf = vec![0i8; cap as usize];
    if CFStringGetCString(s, buf.as_mut_ptr(), cap, UTF8) {
        CStr::from_ptr(buf.as_ptr()).to_string_lossy().into_owned()
    } else {
        String::new()
    }
}

/// Build a CF object (+1 retained; caller releases). Children are released here
/// after the container retains them.
unsafe fn to_cf(v: &Val) -> CFTypeRef {
    match v {
        Val::Str(s) => cfstr(s) as CFTypeRef,
        Val::Bool(b) => {
            let c = if *b { kCFBooleanTrue } else { kCFBooleanFalse };
            CFRetain(c)
        }
        Val::Date(unix) => CFDateCreate(std::ptr::null(), unix - CF_EPOCH),
        Val::Arr(items) => {
            let kids: Vec<CFTypeRef> = items.iter().map(|v| to_cf(v)).collect();
            let arr = CFArrayCreate(
                std::ptr::null(),
                kids.as_ptr(),
                kids.len() as CFIndex,
                &kCFTypeArrayCallBacks,
            );
            for k in kids {
                CFRelease(k);
            }
            arr
        }
        Val::Dict(map) => {
            let keys: Vec<CFTypeRef> = map.keys().map(|k| cfstr(k) as CFTypeRef).collect();
            let vals: Vec<CFTypeRef> = map.values().map(|v| to_cf(v)).collect();
            let dict = CFDictionaryCreate(
                std::ptr::null(),
                keys.as_ptr(),
                vals.as_ptr(),
                keys.len() as CFIndex,
                &kCFTypeDictionaryKeyCallBacks,
                &kCFTypeDictionaryValueCallBacks,
            );
            for k in keys {
                CFRelease(k);
            }
            for v in vals {
                CFRelease(v);
            }
            dict
        }
    }
}

/// Convert a CF object to a `Val` (borrows; does not release). Unknown types
/// (numbers, bools, data) are dropped — our config does not use them.
unsafe fn from_cf(cf: CFTypeRef) -> Option<Val> {
    if cf.is_null() {
        return None;
    }
    let id = CFGetTypeID(cf);
    if id == CFStringGetTypeID() {
        Some(Val::Str(cfstr_to_string(cf)))
    } else if id == CFBooleanGetTypeID() {
        Some(Val::Bool(CFBooleanGetValue(cf)))
    } else if id == CFDateGetTypeID() {
        Some(Val::Date(CFDateGetAbsoluteTime(cf) + CF_EPOCH))
    } else if id == CFArrayGetTypeID() {
        let n = CFArrayGetCount(cf);
        let mut out = Vec::new();
        for i in 0..n {
            if let Some(v) = from_cf(CFArrayGetValueAtIndex(cf, i)) {
                out.push(v);
            }
        }
        Some(Val::Arr(out))
    } else if id == CFDictionaryGetTypeID() {
        let n = CFDictionaryGetCount(cf) as usize;
        let mut keys = vec![std::ptr::null(); n];
        let mut vals = vec![std::ptr::null(); n];
        CFDictionaryGetKeysAndValues(cf, keys.as_mut_ptr(), vals.as_mut_ptr());
        let mut map = BTreeMap::new();
        for i in 0..n {
            if CFGetTypeID(keys[i]) == CFStringGetTypeID() {
                if let Some(v) = from_cf(vals[i]) {
                    map.insert(cfstr_to_string(keys[i]), v);
                }
            }
        }
        Some(Val::Dict(map))
    } else {
        None
    }
}

/// Read one key of a system-wide (`/Library/Preferences/<app>.plist`) domain.
pub fn pref_get(app: &str, key: &str) -> Option<Val> {
    unsafe {
        let (a, k) = (cfstr(app), cfstr(key));
        // Drop this process's cfprefsd cache first, so a write by another
        // process (the CLI, defaults, nix-darwin) is seen.
        CFPreferencesSynchronize(a, kCFPreferencesAnyUser, kCFPreferencesAnyHost);
        let cf = CFPreferencesCopyValue(k, a, kCFPreferencesAnyUser, kCFPreferencesAnyHost);
        let out = from_cf(cf);
        if !cf.is_null() {
            CFRelease(cf);
        }
        CFRelease(a);
        CFRelease(k);
        out
    }
}

/// Set (or, with `None`, remove) one key of the system-wide domain, then flush.
/// Requires root for a `/Library/Preferences` domain.
pub fn pref_set(app: &str, key: &str, val: Option<&Val>) -> bool {
    unsafe {
        let (a, k) = (cfstr(app), cfstr(key));
        let v = val.map(|v| to_cf(v)).unwrap_or(std::ptr::null());
        CFPreferencesSetValue(k, v, a, kCFPreferencesAnyUser, kCFPreferencesAnyHost);
        if !v.is_null() {
            CFRelease(v);
        }
        let ok = CFPreferencesSynchronize(a, kCFPreferencesAnyUser, kCFPreferencesAnyHost);
        CFRelease(a);
        CFRelease(k);
        ok
    }
}

/// Serialize a value to an XML plist (for Apple's own preference file, which we
/// write directly rather than through cfprefsd).
pub fn plist_to_xml(v: &Val) -> Option<Vec<u8>> {
    const XML_V1: isize = 100; // kCFPropertyListXMLFormat_v1_0
    unsafe {
        let obj = to_cf(v);
        let data = CFPropertyListCreateData(std::ptr::null(), obj, XML_V1, 0, std::ptr::null_mut());
        CFRelease(obj);
        if data.is_null() {
            return None;
        }
        let bytes =
            std::slice::from_raw_parts(CFDataGetBytePtr(data), CFDataGetLength(data) as usize)
                .to_vec();
        CFRelease(data);
        Some(bytes)
    }
}

/// Parse a plist (XML or binary) into a value.
pub fn plist_from_bytes(bytes: &[u8]) -> Option<Val> {
    unsafe {
        let data = CFDataCreate(std::ptr::null(), bytes.as_ptr(), bytes.len() as CFIndex);
        if data.is_null() {
            return None;
        }
        let obj = CFPropertyListCreateWithData(
            std::ptr::null(),
            data,
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        );
        CFRelease(data);
        let out = from_cf(obj);
        if !obj.is_null() {
            CFRelease(obj);
        }
        out
    }
}

pub fn now_unix() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

/// Format a Unix timestamp as a short local-ish ISO date for display. Avoids a
/// timezone dependency by showing UTC.
pub fn format_date(unix: f64) -> String {
    let secs = unix as i64;
    // Days since epoch -> civil date (Howard Hinnant's algorithm).
    let days = secs.div_euclid(86400);
    let rem = secs.rem_euclid(86400);
    let (h, mi, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02} {h:02}:{mi:02}:{s:02}Z")
}
