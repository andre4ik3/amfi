//! Raw FFI to the system libraries, plus thin safe wrappers. No third-party code.

#![allow(non_camel_case_types, non_upper_case_globals, clippy::upper_case_acronyms)]

use std::ffi::{c_char, c_int, c_void, CString};
use std::mem;

pub type id = *mut c_void;
pub type SEL = *const c_void;
pub type Class = *mut c_void;
pub type Method = *mut c_void;
pub type Ivar = *mut c_void;
pub type IMP = *const c_void;

pub type mach_port_t = u32;
pub type kern_return_t = c_int;
pub type pid_t = c_int;

pub const RTLD_NOW: c_int = 2;
pub const KERN_SUCCESS: kern_return_t = 0;
pub const PROC_ALL_PIDS: u32 = 1;
pub const PROC_PIDPATHINFO_MAXSIZE: u32 = 4096;
/// Mask that extracts the Class pointer from a non-pointer isa on arm64.
pub const ISA_CLASS_MASK: u64 = 0x0000_000F_FFFF_FFF8;

extern "C" {
    pub fn dlopen(path: *const c_char, mode: c_int) -> *mut c_void;

    pub fn objc_getClass(name: *const c_char) -> Class;
    pub fn sel_registerName(name: *const c_char) -> SEL;
    pub fn class_getClassMethod(cls: Class, sel: SEL) -> Method;
    pub fn method_getImplementation(m: Method) -> IMP;
    pub fn class_getInstanceVariable(cls: Class, name: *const c_char) -> Ivar;
    pub fn ivar_getOffset(iv: Ivar) -> isize;
    pub fn objc_msgSend();

    pub fn proc_listpids(typ: u32, info: u32, buffer: *mut c_void, size: c_int) -> c_int;
    pub fn proc_pidpath(pid: pid_t, buffer: *mut c_void, size: u32) -> c_int;

    pub static mach_task_self_: mach_port_t;
    pub fn task_for_pid(target: mach_port_t, pid: pid_t, t: *mut mach_port_t) -> kern_return_t;
    pub fn mach_port_deallocate(task: mach_port_t, name: mach_port_t) -> kern_return_t;
    pub fn mach_vm_read_overwrite(
        task: mach_port_t,
        address: u64,
        size: u64,
        data: u64,
        out_size: *mut u64,
    ) -> kern_return_t;
    pub fn mach_vm_write(task: mach_port_t, address: u64, data: usize, count: u32)
        -> kern_return_t;
    pub fn mach_error_string(err: kern_return_t) -> *const c_char;

    pub fn sysctlbyname(
        name: *const c_char,
        oldp: *mut c_void,
        oldlenp: *mut usize,
        newp: *const c_void,
        newlen: usize,
    ) -> c_int;

    /// With a null `times`, set the file's access/modification times to now.
    pub fn utimes(path: *const c_char, times: *const c_void) -> c_int;

    pub fn geteuid() -> u32;

    pub fn open(path: *const c_char, flags: c_int) -> c_int;
    pub fn close(fd: c_int) -> c_int;
    pub fn kqueue() -> c_int;
    pub fn kevent(
        kq: c_int,
        changelist: *const KEvent,
        nchanges: c_int,
        eventlist: *mut KEvent,
        nevents: c_int,
        timeout: *const c_void,
    ) -> c_int;
}

pub fn is_root() -> bool {
    unsafe { geteuid() == 0 }
}

// kqueue surface for the event-driven daemon.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct KEvent {
    pub ident: usize,
    pub filter: i16,
    pub flags: u16,
    pub fflags: u32,
    pub data: isize,
    pub udata: *mut c_void,
}

pub const O_EVTONLY: c_int = 0x8000;
pub const EVFILT_VNODE: i16 = -4;
pub const EVFILT_PROC: i16 = -5;
pub const EV_ADD: u16 = 0x0001;
pub const EV_ENABLE: u16 = 0x0004;
pub const EV_CLEAR: u16 = 0x0020;
pub const NOTE_DELETE: u32 = 0x0001;
pub const NOTE_WRITE: u32 = 0x0002;
pub const NOTE_EXTEND: u32 = 0x0004;
pub const NOTE_ATTRIB: u32 = 0x0008;
pub const NOTE_RENAME: u32 = 0x0020;
pub const NOTE_REVOKE: u32 = 0x0040;
pub const NOTE_EXIT: u32 = 0x8000_0000;

pub fn cstr(s: &str) -> CString {
    CString::new(s).expect("interior NUL in static string")
}

pub fn mach_err(kr: kern_return_t) -> String {
    unsafe {
        let p = mach_error_string(kr);
        if p.is_null() {
            format!("mach error {kr}")
        } else {
            std::ffi::CStr::from_ptr(p).to_string_lossy().into_owned()
        }
    }
}

/// Call `objc_msgSend` with a `(id, SEL) -> id` prototype. Safe on arm64 for a
/// zero-argument object-returning selector.
pub unsafe fn msg_send0(recv: id, sel: SEL) -> id {
    let base: unsafe extern "C" fn() = objc_msgSend;
    let f: unsafe extern "C" fn(id, SEL) -> id = mem::transmute(base);
    f(recv, sel)
}

/// Read `len` bytes from `task` at `addr` into `buf`. Never faults.
pub unsafe fn vm_read(task: mach_port_t, addr: u64, buf: *mut u8, len: usize) -> bool {
    let mut got: u64 = 0;
    mach_vm_read_overwrite(task, addr, len as u64, buf as u64, &mut got) == KERN_SUCCESS
        && got == len as u64
}

pub unsafe fn read_u64(task: mach_port_t, addr: u64) -> Option<u64> {
    let mut v: u64 = 0;
    vm_read(task, addr, &mut v as *mut u64 as *mut u8, 8).then_some(v)
}

pub unsafe fn read_u8(task: mach_port_t, addr: u64) -> Option<u8> {
    let mut v: u8 = 0;
    vm_read(task, addr, &mut v, 1).then_some(v)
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
            std::ptr::null(),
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
    let mut pids = vec![0i32; 8192];
    let n = unsafe {
        proc_listpids(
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
    let mut path = vec![0u8; PROC_PIDPATHINFO_MAXSIZE as usize];
    for &pid in &pids[..count.min(pids.len())] {
        if pid <= 0 {
            continue;
        }
        let len = unsafe {
            proc_pidpath(
                pid,
                path.as_mut_ptr() as *mut c_void,
                PROC_PIDPATHINFO_MAXSIZE,
            )
        };
        if len > 0 && &path[..len as usize] == AMFID {
            return Some(pid);
        }
    }
    None
}
