//! Minimal CoreFoundation marshaling: a plist value type that converts to and
//! from CF objects, and CFPreferences access so the config is an ordinary
//! `defaults` domain (manageable by nix-darwin and `defaults`). The CF objects
//! themselves come from the `core-foundation` crate (RAII, so no manual
//! retain/release); this module only maps them to and from `Val`.

use core_foundation::array::CFArray;
use core_foundation::base::{CFType, TCFType};
use core_foundation::boolean::CFBoolean;
use core_foundation::data::CFData;
use core_foundation::date::CFDate;
use core_foundation::dictionary::CFDictionary;
use core_foundation::propertylist::{self, CFPropertyListMutabilityOptions};
use core_foundation::string::CFString;
use core_foundation_sys::propertylist::kCFPropertyListXMLFormat_v1_0;
use std::collections::BTreeMap;

/// Seconds between the Unix epoch and CFAbsoluteTime's 2001-01-01 epoch.
const CF_EPOCH: f64 = 978_307_200.0;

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

impl From<&str> for Val {
    fn from(s: &str) -> Self {
        Val::Str(s.to_string())
    }
}
impl From<String> for Val {
    fn from(s: String) -> Self {
        Val::Str(s)
    }
}
impl From<bool> for Val {
    fn from(b: bool) -> Self {
        Val::Bool(b)
    }
}

impl Val {
    /// Build a `Dict` from string-keyed pairs: `Val::dict([("K", v.into())])`.
    pub fn dict<const N: usize>(pairs: [(&str, Val); N]) -> Val {
        Val::Dict(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
    }
    /// Build an `Arr` from anything iterable of `Val`.
    pub fn arr(items: impl IntoIterator<Item = Val>) -> Val {
        Val::Arr(items.into_iter().collect())
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Val::Str(s) => Some(s),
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

/// Build a CF object from a `Val`. The crate's RAII types release on drop, and
/// containers retain their children, so there is nothing to balance by hand.
fn to_cf(v: &Val) -> CFType {
    match v {
        Val::Str(s) => CFString::new(s).into_CFType(),
        Val::Bool(b) => CFBoolean::from(*b).into_CFType(),
        Val::Date(unix) => CFDate::new(unix - CF_EPOCH).into_CFType(),
        Val::Arr(items) => {
            let kids: Vec<CFType> = items.iter().map(to_cf).collect();
            CFArray::from_CFTypes(&kids).into_CFType()
        }
        Val::Dict(map) => {
            let pairs: Vec<(CFType, CFType)> = map
                .iter()
                .map(|(k, v)| (CFString::new(k).into_CFType(), to_cf(v)))
                .collect();
            CFDictionary::from_CFType_pairs(&pairs).into_CFType()
        }
    }
}

/// Convert a CF object to a `Val`. Unknown types (numbers, data) are dropped —
/// our config does not use them.
fn from_cf(cf: &CFType) -> Option<Val> {
    if let Some(s) = cf.downcast::<CFString>() {
        Some(Val::Str(s.to_string()))
    } else if let Some(b) = cf.downcast::<CFBoolean>() {
        Some(Val::Bool(b.into()))
    } else if let Some(d) = cf.downcast::<CFDate>() {
        Some(Val::Date(d.abs_time() + CF_EPOCH))
    } else if let Some(a) = cf.downcast::<CFArray>() {
        let out = a
            .get_all_values()
            .into_iter()
            .filter_map(|p| from_cf(&unsafe { CFType::wrap_under_get_rule(p) }))
            .collect();
        Some(Val::Arr(out))
    } else if let Some(d) = cf.downcast::<CFDictionary>() {
        let (keys, vals) = d.get_keys_and_values();
        let mut map = BTreeMap::new();
        for (k, v) in keys.into_iter().zip(vals) {
            let key = unsafe { CFType::wrap_under_get_rule(k) };
            if let Some(ks) = key.downcast::<CFString>() {
                if let Some(val) = from_cf(&unsafe { CFType::wrap_under_get_rule(v) }) {
                    map.insert(ks.to_string(), val);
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
    use core_foundation_sys::preferences::{
        kCFPreferencesAnyHost, kCFPreferencesAnyUser, CFPreferencesCopyValue,
        CFPreferencesSynchronize,
    };
    let a = CFString::new(app);
    let k = CFString::new(key);
    unsafe {
        // Drop this process's cfprefsd cache first, so a write by another
        // process (the CLI, defaults, nix-darwin) is seen.
        CFPreferencesSynchronize(
            a.as_concrete_TypeRef(),
            kCFPreferencesAnyUser,
            kCFPreferencesAnyHost,
        );
        let cf = CFPreferencesCopyValue(
            k.as_concrete_TypeRef(),
            a.as_concrete_TypeRef(),
            kCFPreferencesAnyUser,
            kCFPreferencesAnyHost,
        );
        if cf.is_null() {
            return None;
        }
        from_cf(&CFType::wrap_under_create_rule(cf))
    }
}

/// Serialize a value to an XML plist (for Apple's own preference file, which we
/// write directly rather than through cfprefsd).
pub fn plist_to_xml(v: &Val) -> Option<Vec<u8>> {
    let obj = to_cf(v);
    let data = propertylist::create_data(obj.as_CFTypeRef(), kCFPropertyListXMLFormat_v1_0).ok()?;
    Some(data.bytes().to_vec())
}

/// Parse a plist (XML or binary) into a value.
pub fn plist_from_bytes(bytes: &[u8]) -> Option<Val> {
    const IMMUTABLE: CFPropertyListMutabilityOptions = 0;
    let data = CFData::from_buffer(bytes);
    let (plist, _fmt) = propertylist::create_with_data(data, IMMUTABLE).ok()?;
    from_cf(&unsafe { CFType::wrap_under_create_rule(plist) })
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
