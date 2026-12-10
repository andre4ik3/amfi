//! Reconcile the configured allowlist into the live amfid: compile the
//! requirement, write Apple's preference file, make amfid adopt it, and confirm.
//!
//! amfid only re-reads the preference file when it (re)launches — a stably
//! running instance ignores changes (launchd's WatchPaths on the file is
//! inactive while the job runs). So reconciliation tries the current amfid
//! first (which works right after a boot or restart) and, if it does not adopt,
//! restarts amfid so a fresh instance reads the new policy.

use crate::amfid::{self, Amfid};
use crate::config::Configuration;
use crate::{codesign, prefs};
use anyhow::Context;
use std::time::{Duration, Instant};

pub struct Applied {
    pub amfid_pid: i32,
    pub clause_count: usize,
}

/// What to do if amfid is stuck and won't load the new config.
#[derive(Clone, Copy)]
pub enum IfStuck {
    /// Restart amfid to try to get it to pick up the new config.
    Restart,
    /// Leave it alone.
    Leave,
}

/// Compile the config into amfid's requirement, write the preference file, and
/// make amfid adopt it. A fresh amfid (just booted or restarted) adopts
/// directly; a stuck one is handled per `if_stuck`.
pub fn apply(config: Configuration, if_stuck: IfStuck) -> anyhow::Result<Applied> {
    let clauses = config.requirements();
    let requirement = codesign::compile_requirement(&clauses)?;
    prefs::write(&requirement)?;

    let pid = match try_adopt(Duration::from_secs(3)) {
        Ok(pid) => pid,
        Err(e) => {
            if let IfStuck::Leave = if_stuck {
                return Err(e.context("while trying to adopt running amfid"));
            }
            amfid::restart()?;
            try_adopt(Duration::from_secs(10)).context("while trying to adopt restarted amfid")?
        }
    };
    Ok(Applied {
        amfid_pid: pid,
        clause_count: clauses.len(),
    })
}

/// Attaches to amfid, writes the internal build bit, touches its preferences file (so it reloads),
/// and waits until it picks up the changes, to a specified timeout.
fn try_adopt(timeout: Duration) -> anyhow::Result<i32> {
    let amfid = Amfid::attach()?;
    let previous_requirement = amfid.restricted_requirement()?;
    amfid.set_running_internal_build(1)?;
    prefs::trigger_reload()?; // effective while a fresh amfid's launchd watch is armed

    let deadline = Instant::now() + timeout;
    loop {
        let new_requirement = amfid.restricted_requirement()?;
        let unsafe_linking = amfid.allow_unsafe_dynamic_linking()?;
        let gate = amfid.is_running_internal_build()?;
        if new_requirement != 0
            && new_requirement != previous_requirement
            && unsafe_linking == 0
            && gate == 1
        {
            return Ok(amfid.pid());
        }
        if Instant::now() >= deadline {
            anyhow::bail!("deadline exceeded");
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}
