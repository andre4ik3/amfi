//! Everything amfid and AppleMobileFileIntegrity.framework, particularly hooking into internals,
//! lives here.

use crate::sys::*;
use objc2::runtime::{AnyClass, AnyObject};
use objc2::{msg_send, sel};
use std::ffi::{CStr, c_int, c_void};
use std::process::Command;

use crate::sys::read_u64;
use core_foundation::base::TCFType;
use core_foundation::string::CFString;
use core_foundation_sys::string::CFStringRef;
use libc::{RTLD_NOW, dlopen};
use mach2::kern_return::KERN_SUCCESS;
use mach2::mach_port::mach_port_deallocate;
use mach2::port::mach_port_t;
use mach2::traps::{mach_task_self, task_for_pid};
use mach2::vm::mach_vm_write;
use security_framework_sys::code_signing::SecRequirementRef;
use std::sync::LazyLock;
use sysctl::Sysctl;

/// Mask that extracts the Class pointer from a non-pointer isa on arm64.
const ISA_CLASS_MASK: u64 = 0x0000_000F_FFFF_FFF8;

static REQUIREMENTS_MANAGER: LazyLock<&AnyClass> = LazyLock::new(|| {
    let ret;
    unsafe {
        ret = dlopen(c"/System/Library/PrivateFrameworks/AppleMobileFileIntegrity.framework/AppleMobileFileIntegrity".as_ptr(), RTLD_NOW);
    }
    assert!(
        !ret.is_null(),
        "failed to dlopen AppleMobileFileIntegrity.framework"
    );
    AnyClass::get(c"AMFIRequirementsManager").expect("AMFIRequirementsManager not found")
});

pub static CS_DEFAULT_REQUIREMENT: LazyLock<String> = LazyLock::new(|| unsafe {
    let mgr: *mut AnyObject = msg_send![*REQUIREMENTS_MANAGER, sharedManager];
    assert!(!mgr.is_null(), "sharedManager returned nil");
    let req: *mut crate::codesign::SecRequirementStruct = msg_send![mgr, restrictedRequirement];
    let req = req as SecRequirementRef;
    assert!(!req.is_null(), "no stock restricted requirement");
    let mut s: CFStringRef = std::ptr::null();
    let st = crate::codesign::SecRequirementCopyString(req, 0, &mut s);
    assert!(
        st == 0 && !s.is_null(),
        "cannot read stock requirement ({st})"
    );
    CFString::wrap_under_create_rule(s).to_string()
});

fn ivar_offset(name: &CStr) -> u64 {
    REQUIREMENTS_MANAGER
        .instance_variable(name)
        .unwrap_or_else(|| panic!("ivar {name:?} not found"))
        .offset() as u64
}

static OFFSET_RESTRICTED_REQUIREMENT: LazyLock<u64> =
    LazyLock::new(|| ivar_offset(c"_restrictedRequirement"));

static OFFSET_ALLOW_UNSAFE_DYNAMIC_LINKING: LazyLock<u64> =
    LazyLock::new(|| ivar_offset(c"_allowUnsafeDynamicLinking"));

static OFFSET_IS_RUNNING_INTERNAL_BUILD: LazyLock<u64> =
    LazyLock::new(|| ivar_offset(c"_isRunningInternalBuild"));

static SHARED_MANAGER_SLOT: LazyLock<u64> = LazyLock::new(|| {
    let local: *mut AnyObject = unsafe { msg_send![*REQUIREMENTS_MANAGER, sharedManager] };
    assert!(
        !local.is_null(),
        "+[AMFIRequirementsManager sharedManager] returned nil"
    );

    let m = REQUIREMENTS_MANAGER
        .class_method(sel!(sharedManager))
        .expect("no +sharedManager method");
    let code = m.implementation() as usize as *const u32;

    let mut page = [0u64; 32];
    let mut have = [false; 32];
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
                return slot;
            }
        } else if w == 0xD65F_0FFF || w == 0xD65F_03C0 {
            break; // retab / ret
        }
    }
    panic!("could not find singleton slot in +[AMFIRequirementsManager sharedManager]")
});

static PAC_MASK: LazyLock<u64> = LazyLock::new(|| {
    let bits = *sysctl::Ctl::new("machdep.virtual_address_size")
        .unwrap()
        .value()
        .unwrap()
        .as_int()
        .unwrap();
    (1u64 << bits) - 1
});

/// An attached, validated handle to the live amfid.
pub struct Amfid {
    task: mach_port_t,
    pid: libc::pid_t,
    manager: u64,
}

impl Amfid {
    pub fn pid(&self) -> libc::pid_t {
        self.pid
    }

    /// Find amfid (starting it if needed), take its task port, locate and
    /// validate its AMFIRequirementsManager singleton.
    pub fn attach() -> anyhow::Result<Amfid> {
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

        let mut remote = unsafe { read_u64(task, *SHARED_MANAGER_SLOT) }
            .ok_or_else(|| anyhow::anyhow!("cannot read singleton slot in amfid"))?;
        if remote == 0 {
            // amfid is up but has not validated anything yet; nudge it.
            poke_amfid();
            std::thread::sleep(std::time::Duration::from_millis(200));
            remote = unsafe { read_u64(task, *SHARED_MANAGER_SLOT) }.unwrap_or(0);
        }
        anyhow::ensure!(
            remote != 0,
            "amfid has not created its AMFIRequirementsManager yet"
        );
        let manager = remote & *PAC_MASK;

        // An ObjC object here, not a stale word: its isa's class bits must match.
        let remote_isa = unsafe { read_u64(task, manager) }
            .ok_or_else(|| anyhow::anyhow!("cannot read manager isa"))?;
        anyhow::ensure!(
            (remote_isa & ISA_CLASS_MASK)
                == (*REQUIREMENTS_MANAGER as *const AnyClass as u64 & ISA_CLASS_MASK),
            "object in amfid is not an AMFIRequirementsManager"
        );

        let amfid = Amfid { task, pid, manager };
        // Both BOOL ivars must actually read as booleans.
        anyhow::ensure!(
            amfid.is_running_internal_build()? <= 1 && amfid.allow_unsafe_dynamic_linking()? <= 1,
            "AMFIRequirementsManager ivars do not read as booleans"
        );
        Ok(amfid)
    }

    fn byte(&self, off: u64) -> anyhow::Result<u8> {
        unsafe { read_u8(self.task, self.manager + off) }
            .ok_or_else(|| anyhow::anyhow!("amfid disappeared during read"))
    }

    pub fn is_running_internal_build(&self) -> anyhow::Result<u8> {
        self.byte(*OFFSET_IS_RUNNING_INTERNAL_BUILD)
    }

    pub fn allow_unsafe_dynamic_linking(&self) -> anyhow::Result<u8> {
        self.byte(*OFFSET_ALLOW_UNSAFE_DYNAMIC_LINKING)
    }

    pub fn restricted_requirement(&self) -> anyhow::Result<u64> {
        unsafe { read_u64(self.task, self.manager + *OFFSET_RESTRICTED_REQUIREMENT) }
            .ok_or_else(|| anyhow::anyhow!("amfid disappeared during read"))
    }

    pub fn set_running_internal_build(&self, value: u8) -> anyhow::Result<()> {
        if self.is_running_internal_build()? == value {
            return Ok(());
        }
        let kr = unsafe {
            mach_vm_write(
                self.task,
                self.manager + *OFFSET_IS_RUNNING_INTERNAL_BUILD,
                &value as *const u8 as usize,
                1,
            )
        };
        anyhow::ensure!(
            kr == KERN_SUCCESS,
            "write to amfid failed: {}",
            mach_err(kr)
        );
        anyhow::ensure!(
            self.is_running_internal_build()? == value,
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

fn ensure_amfid() -> anyhow::Result<libc::pid_t> {
    if let Some(pid) = find() {
        return Ok(pid);
    }
    poke_amfid();
    if let Some(pid) = find() {
        return Ok(pid);
    }
    // Last resort: ask launchd to start it, then wait for it to appear.
    let _ = Command::new("/bin/launchctl")
        .args(["kickstart", "system/com.apple.MobileFileIntegrity"])
        .status();
    for _ in 0..50 {
        if let Some(pid) = find() {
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
    let old = find();
    let status = Command::new("/bin/launchctl")
        .args(["kickstart", "-k", "system/com.apple.MobileFileIntegrity"])
        .status();
    anyhow::ensure!(
        matches!(status, Ok(s) if s.success()),
        "cannot restart amfid via launchctl"
    );
    for _ in 0..100 {
        match find() {
            Some(pid) if Some(pid) != old => return Ok(()),
            _ => std::thread::sleep(std::time::Duration::from_millis(100)),
        }
    }
    // A fresh pid never appeared; amfid may simply be slow to be re-spawned
    // on demand. Nudge it and accept whatever is running.
    poke_amfid();
    anyhow::ensure!(find().is_some(), "amfid did not come back after restart");
    Ok(())
}

/// Find the pid of the running `amfid`, if any.
pub fn find() -> Option<libc::pid_t> {
    const AMFID: &[u8] = b"/usr/libexec/amfid";
    const PROC_ALL_PIDS: u32 = 1; // not exposed by libc
    let path_max = libc::PROC_PIDPATHINFO_MAXSIZE as usize;
    let mut pids = vec![0i32; 8192];
    let n = unsafe {
        libc::proc_listpids(
            PROC_ALL_PIDS,
            0,
            pids.as_mut_ptr() as *mut c_void,
            (pids.len() * size_of::<libc::pid_t>()) as c_int,
        )
    };
    if n <= 0 {
        return None;
    }
    let count = (n as usize) / size_of::<libc::pid_t>();
    let mut path = vec![0u8; path_max];
    for &pid in &pids[..count.min(pids.len())] {
        if pid <= 0 {
            continue;
        }
        let len =
            unsafe { libc::proc_pidpath(pid, path.as_mut_ptr() as *mut c_void, path_max as u32) };
        if len > 0 && &path[..len as usize] == AMFID {
            return Some(pid);
        }
    }
    None
}
