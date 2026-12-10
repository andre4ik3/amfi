//! System interface: thin helpers over the `libc` and `mach2` crates — the
//! "never faults" task-memory reads, the amfid/PAC helpers, and the re-exports
//! used across the crate. The ObjC runtime is reached directly through `objc2`
//! at its two call sites (src/amfid.rs, src/codesign.rs); the Security and
//! CoreFoundation surface lives in src/codesign.rs and src/cf.rs.

#![allow(clippy::upper_case_acronyms)]

use std::ffi::{c_int, c_void, CStr, CString};
use std::mem;

// Re-exports used verbatim across the crate. `kevent` is both a struct and a
// function in libc; it is pulled in under both names so `KEvent { .. }` (type)
// and `kevent(..)` (call) each resolve.
pub use libc::{
    close, dlopen, kevent, kevent as KEvent, kqueue, open, pid_t, sysctlbyname, utimes,
    EVFILT_PROC, EVFILT_VNODE, EV_ADD, EV_CLEAR, EV_ENABLE, NOTE_ATTRIB, NOTE_DELETE, NOTE_EXIT,
    NOTE_EXTEND, NOTE_RENAME, NOTE_REVOKE, NOTE_WRITE, O_EVTONLY, RTLD_NOW,
};
pub use mach2::kern_return::{kern_return_t, KERN_SUCCESS};
pub use mach2::mach_port::mach_port_deallocate;
pub use mach2::port::mach_port_t;
pub use mach2::traps::{mach_task_self, task_for_pid};
pub use mach2::vm::mach_vm_write;

/// Mask that extracts the Class pointer from a non-pointer isa on arm64.
pub const ISA_CLASS_MASK: u64 = 0x0000_000F_FFFF_FFF8;

pub fn is_root() -> bool {
    unsafe { libc::geteuid() == 0 }
}

pub fn cstr(s: &str) -> CString {
    CString::new(s).expect("interior NUL in static string")
}

pub fn mach_err(kr: kern_return_t) -> String {
    unsafe {
        let p = mach2::mach_error::mach_error_string(kr);
        if p.is_null() {
            format!("mach error {kr}")
        } else {
            CStr::from_ptr(p).to_string_lossy().into_owned()
        }
    }
}

// --- task memory ---

/// Read `len` bytes from `task` at `addr` into `buf`. Never faults.
pub unsafe fn vm_read(task: mach_port_t, addr: u64, buf: *mut u8, len: usize) -> bool {
    let mut got: u64 = 0;
    unsafe { mach2::vm::mach_vm_read_overwrite(task, addr, len as u64, buf as u64, &mut got) == KERN_SUCCESS
        && got == len as u64 }
}

pub unsafe fn read_u64(task: mach_port_t, addr: u64) -> Option<u64> {
    let mut v: u64 = 0;
    unsafe { vm_read(task, addr, &mut v as *mut u64 as *mut u8, 8).then_some(v) }
}

pub unsafe fn read_u8(task: mach_port_t, addr: u64) -> Option<u8> {
    let mut v: u8 = 0;
   unsafe { vm_read(task, addr, &mut v, 1).then_some(v) }
}

/// The usable virtual-address bits, for stripping pointer-authentication bits
/// off pointers read out of an arm64e process.
pub fn pac_mask() -> u64 {
    let mut bits: u32 = 0;
    let mut len = mem::size_of::<u32>();
    let name = cstr("machdep.virtual_address_size");
    let rc = unsafe {
        sysctlbyname(
            name.as_ptr(),
            &mut bits as *mut u32 as *mut c_void,
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 || bits == 0 || bits >= 64 {
        u64::MAX
    } else {
        (1u64 << bits) - 1
    }
}

/// Find the pid of the running `amfid`, if any.
pub fn find_amfid() -> Option<pid_t> {
    const AMFID: &[u8] = b"/usr/libexec/amfid";
    const PROC_ALL_PIDS: u32 = 1; // not exposed by libc
    let path_max = libc::PROC_PIDPATHINFO_MAXSIZE as usize;
    let mut pids = vec![0i32; 8192];
    let n = unsafe {
        libc::proc_listpids(
            PROC_ALL_PIDS,
            0,
            pids.as_mut_ptr() as *mut c_void,
            (pids.len() * mem::size_of::<pid_t>()) as c_int,
        )
    };
    if n <= 0 {
        return None;
    }
    let count = (n as usize) / mem::size_of::<pid_t>();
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
