//! Reconcile the configured allowlist into the live amfid: compile the
//! requirement, write Apple's preference file, make amfid adopt it, and confirm.
//!
//! amfid only re-reads the preference file when it (re)launches — a stably
//! running instance ignores changes (launchd's WatchPaths on the file is
//! inactive while the job runs). So reconciliation tries the current amfid
//! first (which works right after a boot or restart) and, if it does not adopt,
//! restarts amfid so a fresh instance reads the new policy.

use crate::amfid::{self, Amfid, Layout};
use crate::{codesign, config, prefs};
use std::time::{Duration, Instant};

pub struct Applied {
    pub amfid_pid: i32,
    pub clause_count: usize,
}

/// The compiled requirement for the current config — used to detect no-op
/// re-asserts without touching amfid.
pub fn requirement() -> anyhow::Result<String> {
    let clauses = config::all_clauses();
    codesign::compile_requirement(&codesign::stock_requirement()?, &clauses)
}

/// Reconcile, restarting amfid if a stably running instance will not adopt.
/// Used by the CLI and the daemon's config path.
pub fn apply(layout: &Layout) -> anyhow::Result<Applied> {
    reconcile(layout, true)
}

/// Reconcile without restarting amfid — for the daemon's amfid-exit handler,
/// where amfid is already fresh and a restart would loop.
pub fn reassert(layout: &Layout) -> anyhow::Result<Applied> {
    reconcile(layout, false)
}

fn reconcile(layout: &Layout, may_restart: bool) -> anyhow::Result<Applied> {
    let clauses = config::all_clauses();
    let requirement = codesign::compile_requirement(&codesign::stock_requirement()?, &clauses)?;
    prefs::ensure_ours_or_absent()?;
    prefs::write(&requirement)?;

    // A fresh amfid (just booted or restarted) adopts directly.
    if let Some(pid) = try_adopt(layout, Duration::from_secs(3))? {
        return Ok(Applied {
            amfid_pid: pid,
            clause_count: clauses.len(),
        });
    }
    // Stuck: restart amfid so a fresh instance reads the new policy.
    if may_restart {
        amfid::restart()?;
        if let Some(pid) = try_adopt(layout, Duration::from_secs(10))? {
            return Ok(Applied {
                amfid_pid: pid,
                clause_count: clauses.len(),
            });
        }
    }
    anyhow::bail!("amfid did not adopt the policy");
}

/// Set the gate, trigger a reload, and wait for amfid to adopt the preference
/// (its requirement changes and unsafe linking stays off). Returns the amfid pid
/// on success, or None on timeout.
fn try_adopt(layout: &Layout, timeout: Duration) -> anyhow::Result<Option<i32>> {
    // amfid is launch-on-demand and can pressure-exit at any moment. If it
    // vanishes while we are attaching or reading it, that is not a failure: a
    // fresh instance is coming and the caller re-attaches. Treat every amfid
    // read error here as "not adopted yet" (None) rather than surfacing it.
    let Ok(amfid) = Amfid::attach(layout) else {
        return Ok(None);
    };
    let Ok(before) = amfid.restricted_requirement(layout) else {
        return Ok(None);
    };
    if amfid.set_gate(layout, 1).is_err() {
        return Ok(None);
    }
    prefs::trigger_reload()?; // effective while a fresh amfid's launchd watch is armed

    let deadline = Instant::now() + timeout;
    loop {
        let (Ok(adopted), Ok(unsafe_linking), Ok(gate)) = (
            amfid.restricted_requirement(layout),
            amfid.unsafe_linking(layout),
            amfid.gate(layout),
        ) else {
            return Ok(None);
        };
        if adopted != 0 && adopted != before && unsafe_linking == 0 && gate == 1 {
            return Ok(Some(amfid.pid()));
        }
        if Instant::now() >= deadline {
            return Ok(None);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}
