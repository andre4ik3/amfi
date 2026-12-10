use crate::amfid::{self, Amfid};
use crate::config::Configuration;
use crate::prefs;
use anyhow::Context;
use std::time::{Duration, Instant};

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
pub fn apply(config: Configuration, if_stuck: IfStuck) -> anyhow::Result<i32> {
    let requirement = config
        .requirements()
        .context("while getting requirements")?;

    prefs::write(requirement)?;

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

    Ok(pid)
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
