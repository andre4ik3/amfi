//! Reconcile the configured allowlist into the live amfid: compile the
//! requirement, write Apple's preference file, set the gate byte, trigger a
//! reload, and confirm amfid adopted the policy. Used by the CLI (synchronous
//! allow/remove) and by the daemon (on amfid restart or config change).

use crate::amfid::{Amfid, Layout};
use crate::err::Result;
use crate::{bail, codesign, config, prefs};
use std::time::{Duration, Instant};

pub struct Applied {
    pub amfid_pid: i32,
    pub hash_count: usize,
}

/// Make amfid enforce `(stock) or <configured cdhashes>`, with unsafe dynamic
/// linking off. Blocks until amfid adopts it (up to 5s) or fails.
pub fn apply(layout: &Layout) -> Result<Applied> {
    let entries = config::load();
    let hashes = config::all_hashes(&entries);
    let stock = codesign::stock_requirement()?;
    let requirement = codesign::compile_requirement(&stock, &hashes)?;

    // Never replace a preference file owned by another tool.
    prefs::ensure_ours_or_absent()?;

    let amfid = Amfid::attach(layout)?;
    let before = amfid.restricted_requirement(layout)?;

    prefs::write(&requirement)?;
    amfid.set_gate(layout, 1)?;
    prefs::trigger_reload()?;

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let adopted = amfid.restricted_requirement(layout)?;
        let unsafe_linking = amfid.unsafe_linking(layout)?;
        let gate = amfid.gate(layout)?;
        if adopted != 0 && adopted != before && unsafe_linking == 0 && gate == 1 {
            return Ok(Applied {
                amfid_pid: amfid.pid(),
                hash_count: hashes.len(),
            });
        }
        if Instant::now() >= deadline {
            bail!("amfid did not adopt the policy within 5 seconds");
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}
