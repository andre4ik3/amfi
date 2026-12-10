//! System interface: thin helpers over the `libc` and `mach2` crates — the
//! "never faults" task-memory reads, the amfid/PAC helpers, and the re-exports
//! used across the crate. The ObjC runtime is reached directly through `objc2`
//! at its two call sites (src/amfid.rs, src/codesign.rs); the Security and
//! CoreFoundation surface lives in src/codesign.rs and src/cf.rs.

#![allow(clippy::upper_case_acronyms)]

use std::ffi::CStr;

use mach2::kern_return::{KERN_SUCCESS, kern_return_t};
use mach2::port::mach_port_t;

pub fn is_root() -> bool {
    unsafe { libc::geteuid() == 0 }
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
    unsafe {
        mach2::vm::mach_vm_read_overwrite(task, addr, len as u64, buf as u64, &mut got)
            == KERN_SUCCESS
            && got == len as u64
    }
}

pub unsafe fn read_u64(task: mach_port_t, addr: u64) -> Option<u64> {
    let mut v: u64 = 0;
    unsafe { vm_read(task, addr, &mut v as *mut u64 as *mut u8, 8).then_some(v) }
}

pub unsafe fn read_u8(task: mach_port_t, addr: u64) -> Option<u8> {
    let mut v: u8 = 0;
    unsafe { vm_read(task, addr, &mut v, 1).then_some(v) }
}
