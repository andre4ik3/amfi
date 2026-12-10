//! The privileged core: resolve AMFIRequirementsManager's layout in our own
//! process, then attach to amfid and read/write the one gate byte that makes it
//! honour the code-requirements preference. Proven read-only by the spike; the
//! only write is a single BOOL into a malloc'd heap object (no code patching,
//! so `vm.cs_system_enforcement` is irrelevant).

use crate::sys::*;
use objc2::runtime::{AnyClass, AnyObject};
use objc2::{msg_send, sel};
use std::process::Command;

const FRAMEWORK: &str =
    "/System/Library/PrivateFrameworks/AppleMobileFileIntegrity.framework/AppleMobileFileIntegrity";
const MANAGER_CLASS: &str = "AMFIRequirementsManager";
const UNSUPPORTED: &str = "this macOS build is not supported (amfid layout changed)";

/// Offsets and addresses resolved once, in this process, from the live ObjC
/// runtime — never hardcoded. A layout change is an error, not a wild write.
pub struct Layout {
    class: &'static AnyClass,
    pub off_restricted: u64,
    pub off_unsafe: u64,
    pub off_internal: u64,
    slot: u64,
    pac: u64,
}

impl Layout {
    pub fn resolve() -> anyhow::Result<Layout> {
        unsafe {
            if dlopen(cstr(FRAMEWORK).as_ptr(), RTLD_NOW).is_null() {
                anyhow::bail!("dlopen AppleMobileFileIntegrity failed");
            }
            let class = AnyClass::get(c"AMFIRequirementsManager").ok_or_else(|| {
                anyhow::anyhow!("class {MANAGER_CLASS} not found - {UNSUPPORTED}")
            })?;
            let off_restricted = ivar_offset(class, "_restrictedRequirement")?;
            let off_unsafe = ivar_offset(class, "_allowUnsafeDynamicLinking")?;
            let off_internal = ivar_offset(class, "_isRunningInternalBuild")?;

            let local: *mut AnyObject = msg_send![class, sharedManager];
            anyhow::ensure!(
                !local.is_null(),
                "+[{MANAGER_CLASS} sharedManager] returned nil"
            );
            let slot = singleton_slot(class, local)?;

            Ok(Layout {
                class,
                off_restricted,
                off_unsafe,
                off_internal,
                slot,
                pac: pac_mask(),
            })
        }
    }
}

unsafe fn ivar_offset(class: &AnyClass, name: &str) -> anyhow::Result<u64> {
    let iv = class
        .instance_variable(cstr(name).as_c_str())
        .ok_or_else(|| anyhow::anyhow!(format!("ivar {name} not found — {UNSUPPORTED}")))?;
    Ok(iv.offset() as u64)
}

/// Decode `+[AMFIRequirementsManager sharedManager]` and return the static slot
/// it loads the singleton out of, identified by matching the singleton this
/// process just built. The slot lives in the dyld shared cache at the same VA
/// in every process (confirmed across arch), so amfid's singleton is at the
/// same address this resolves.
unsafe fn singleton_slot(class: &AnyClass, local: *mut AnyObject) -> anyhow::Result<u64> {
    let m = class
        .class_method(sel!(sharedManager))
        .ok_or_else(|| anyhow::anyhow!(format!("no +sharedManager method — {UNSUPPORTED}")))?;
    let code = m.implementation() as usize as *const u32;

    let mut page = [0u64; 32];
    let mut have = [false; 32];
    let mut found = 0u64;
    for i in 0..64isize {
        let w = unsafe { *code.offset(i) };
        if (w & 0x9F00_0000) == 0x9000_0000 {
            // ADRP Xd, #imm
            let rd = (w & 0x1F) as usize;
            let mut imm: i64 = ((((w >> 5) & 0x7FFFF) << 2) | ((w >> 29) & 3)) as i64;
            if imm & (1 << 20) != 0 {
                imm -= 1 << 21;
            }
            let pc = unsafe { code.offset(i) } as u64;
            page[rd] = (pc & !0xFFF).wrapping_add((imm << 12) as u64);
            have[rd] = true;
        } else if (w & 0xFFC0_0000) == 0xF940_0000 {
            // LDR Xt, [Xn, #imm12*8]
            let rn = ((w >> 5) & 0x1F) as usize;
            if !have[rn] {
                continue;
            }
            let slot = page[rn].wrapping_add((((w >> 10) & 0xFFF) * 8) as u64);
            if unsafe { read_u64(mach_task_self(), slot) } == Some(local as u64) {
                found = slot;
            }
        } else if w == 0xD65F_0FFF || w == 0xD65F_03C0 {
            break; // retab / ret
        }
    }
    anyhow::ensure!(
        found != 0,
        "could not find singleton slot in +sharedManager — {UNSUPPORTED}"
    );
    Ok(found)
}

/// An attached, validated handle to the live amfid.
pub struct Amfid {
    task: mach_port_t,
    pid: pid_t,
    manager: u64,
}

impl Amfid {
    pub fn pid(&self) -> pid_t {
        self.pid
    }

    /// Find amfid (starting it if needed), take its task port, locate and
    /// validate its AMFIRequirementsManager singleton.
    pub fn attach(layout: &Layout) -> anyhow::Result<Amfid> {
        let pid = ensure_amfid()?;
        let mut task: mach_port_t = 0;
        let kr = unsafe { task_for_pid(mach_task_self(), pid, &mut task) };
        if kr != KERN_SUCCESS {
            anyhow::bail!(
                "task_for_pid({pid}): {}\n       needs root and SIP debugging restrictions off \
                 (csrutil disable, or `csrutil enable --without debug`)",
                mach_err(kr)
            );
        }

        let mut remote = unsafe { read_u64(task, layout.slot) }
            .ok_or_else(|| anyhow::anyhow!("cannot read singleton slot in amfid"))?;
        if remote == 0 {
            // amfid is up but has not validated anything yet; nudge it.
            poke_amfid();
            std::thread::sleep(std::time::Duration::from_millis(200));
            remote = unsafe { read_u64(task, layout.slot) }.unwrap_or(0);
        }
        anyhow::ensure!(remote != 0, "amfid has not created its {MANAGER_CLASS} yet");
        let manager = remote & layout.pac;

        // An ObjC object here, not a stale word: its isa's class bits must match.
        let remote_isa = unsafe { read_u64(task, manager) }
            .ok_or_else(|| anyhow::anyhow!("cannot read manager isa"))?;
        anyhow::ensure!(
            (remote_isa & ISA_CLASS_MASK)
                == (layout.class as *const AnyClass as u64 & ISA_CLASS_MASK),
            "object in amfid is not an {MANAGER_CLASS} — {UNSUPPORTED}"
        );

        let amfid = Amfid { task, pid, manager };
        // Both BOOL ivars must actually read as booleans.
        anyhow::ensure!(
            amfid.gate(layout)? <= 1 && amfid.unsafe_linking(layout)? <= 1,
            "{MANAGER_CLASS} ivars do not read as booleans — {UNSUPPORTED}"
        );
        Ok(amfid)
    }

    fn byte(&self, off: u64) -> anyhow::Result<u8> {
        unsafe { read_u8(self.task, self.manager + off) }
            .ok_or_else(|| anyhow::anyhow!("amfid disappeared during read"))
    }

    /// `_isRunningInternalBuild` — the gate that makes amfid read the preference.
    pub fn gate(&self, l: &Layout) -> anyhow::Result<u8> {
        self.byte(l.off_internal)
    }

    pub fn unsafe_linking(&self, l: &Layout) -> anyhow::Result<u8> {
        self.byte(l.off_unsafe)
    }

    /// The pointer value of `_restrictedRequirement`; changes when amfid adopts
    /// a new requirement, which is how adoption is confirmed.
    pub fn restricted_requirement(&self, l: &Layout) -> anyhow::Result<u64> {
        unsafe { read_u64(self.task, self.manager + l.off_restricted) }
            .ok_or_else(|| anyhow::anyhow!("amfid disappeared during read"))
    }

    /// Write one byte into the manager, reading it back to confirm. Never writes
    /// what is already there.
    pub fn set_gate(&self, l: &Layout, value: u8) -> anyhow::Result<()> {
        let addr = self.manager + l.off_internal;
        if self.byte(l.off_internal)? == value {
            return Ok(());
        }
        let kr = unsafe { mach_vm_write(self.task, addr, &value as *const u8 as usize, 1) };
        anyhow::ensure!(
            kr == KERN_SUCCESS,
            "write to amfid failed: {}",
            mach_err(kr)
        );
        anyhow::ensure!(
            self.byte(l.off_internal)? == value,
            "gate write did not take"
        );
        Ok(())
    }
}

impl Drop for Amfid {
    fn drop(&mut self) {
        if self.task != 0 {
            unsafe { mach_port_deallocate(mach_task_self(), self.task) };
        }
    }
}

/// Validating this ad-hoc signed binary forces the kernel to ask amfid, which
/// both starts it and makes it build the singleton.
fn poke_amfid() {
    if let Ok(exe) = std::env::current_exe() {
        let _ = Command::new(exe).arg("nop").status();
    }
}

fn ensure_amfid() -> anyhow::Result<pid_t> {
    if let Some(pid) = find_amfid() {
        return Ok(pid);
    }
    poke_amfid();
    if let Some(pid) = find_amfid() {
        return Ok(pid);
    }
    // Last resort: ask launchd to start it, then wait for it to appear.
    let _ = Command::new("/bin/launchctl")
        .args(["kickstart", "system/com.apple.MobileFileIntegrity"])
        .status();
    for _ in 0..50 {
        if let Some(pid) = find_amfid() {
            return Ok(pid);
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    anyhow::bail!("amfid is not running and could not be started");
}

/// Restart amfid so a fresh instance re-reads the preference file. A stably
/// running amfid will not re-read it (launchd's WatchPaths on the file is
/// inactive while the job runs), so `utimes` alone cannot reload it — only a
/// relaunch does. Returns once a new amfid is up.
pub fn restart() -> anyhow::Result<()> {
    let old = find_amfid();
    let status = Command::new("/bin/launchctl")
        .args(["kickstart", "-k", "system/com.apple.MobileFileIntegrity"])
        .status();
    anyhow::ensure!(
        matches!(status, Ok(s) if s.success()),
        "cannot restart amfid via launchctl"
    );
    for _ in 0..100 {
        match find_amfid() {
            Some(pid) if Some(pid) != old => return Ok(()),
            _ => std::thread::sleep(std::time::Duration::from_millis(100)),
        }
    }
    // A fresh pid never appeared; amfid may simply be slow to be re-spawned
    // on demand. Nudge it and accept whatever is running.
    poke_amfid();
    anyhow::ensure!(
        find_amfid().is_some(),
        "amfid did not come back after restart"
    );
    Ok(())
}
