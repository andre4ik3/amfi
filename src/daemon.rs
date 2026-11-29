//! The reconciler. It sleeps in `kevent()` — no polling — and wakes only when
//! amfid exits (so a fresh amfid gets the gate byte again) or the config file
//! changes (so edits take effect). amfid is launch-on-demand with pressured
//! exit, so each new instance starts with the gate at zero; re-poking it on
//! NOTE_EXIT effectively pins a poked amfid.

use crate::amfid::Layout;
use crate::apply::apply;
use crate::err::Result;
use crate::sys::*;
use crate::{bail, cf, config, ensure};

pub fn run() -> Result<()> {
    ensure!(is_root(), "the daemon must run as root");
    log("daemon starting");

    let layout = Layout::resolve()?;
    reassert(&layout);
    config::ensure_file()?;

    let kq = unsafe { kqueue() };
    ensure!(
        kq >= 0,
        "kqueue() failed: {}",
        std::io::Error::last_os_error()
    );

    let mut cfg_fd = open_evtonly(config::FILE)?;
    watch_vnode(kq, cfg_fd)?;
    if let Some(pid) = find_amfid() {
        watch_proc(kq, pid)?;
    }

    loop {
        let mut ev = KEvent {
            ident: 0,
            filter: 0,
            flags: 0,
            fflags: 0,
            data: 0,
            udata: std::ptr::null_mut(),
        };
        let n = unsafe { kevent(kq, std::ptr::null(), 0, &mut ev, 1, std::ptr::null()) };
        if n < 0 {
            if std::io::Error::last_os_error().raw_os_error() == Some(4) {
                continue; // EINTR
            }
            bail!("kevent() failed: {}", std::io::Error::last_os_error());
        }
        if n == 0 {
            continue;
        }

        match ev.filter {
            EVFILT_PROC if ev.fflags & NOTE_EXIT != 0 => {
                log("amfid exited; re-asserting policy");
                reassert(&layout);
                if let Some(pid) = find_amfid() {
                    let _ = watch_proc(kq, pid); // re-arm on the new amfid
                }
            }
            EVFILT_VNODE => {
                log("config changed; re-asserting policy");
                // cfprefsd replaces the file by rename, so the fd goes stale.
                if ev.fflags & (NOTE_DELETE | NOTE_RENAME | NOTE_REVOKE) != 0 {
                    unsafe { close(cfg_fd) };
                    if let Ok(fd) = open_evtonly(config::FILE) {
                        cfg_fd = fd;
                        let _ = watch_vnode(kq, cfg_fd);
                    }
                }
                reassert(&layout);
            }
            _ => {}
        }
    }
}

fn reassert(layout: &Layout) {
    match apply(layout) {
        Ok(a) => log(&format!(
            "policy applied: {} cdhashes, amfid pid {}",
            a.hash_count, a.amfid_pid
        )),
        Err(e) => log(&format!("apply failed: {e}")),
    }
}

fn open_evtonly(path: &str) -> Result<i32> {
    let c = cstr(path);
    let fd = unsafe { open(c.as_ptr(), O_EVTONLY) };
    ensure!(
        fd >= 0,
        "cannot open {path} to watch: {}",
        std::io::Error::last_os_error()
    );
    Ok(fd)
}

fn watch_vnode(kq: i32, fd: i32) -> Result<()> {
    let ev = KEvent {
        ident: fd as usize,
        filter: EVFILT_VNODE,
        flags: EV_ADD | EV_CLEAR,
        fflags: NOTE_WRITE | NOTE_DELETE | NOTE_RENAME | NOTE_EXTEND | NOTE_ATTRIB | NOTE_REVOKE,
        data: 0,
        udata: std::ptr::null_mut(),
    };
    register(kq, &ev)
}

fn watch_proc(kq: i32, pid: i32) -> Result<()> {
    let ev = KEvent {
        ident: pid as usize,
        filter: EVFILT_PROC,
        flags: EV_ADD | EV_CLEAR | EV_ENABLE,
        fflags: NOTE_EXIT,
        data: 0,
        udata: std::ptr::null_mut(),
    };
    register(kq, &ev)
}

fn register(kq: i32, ev: &KEvent) -> Result<()> {
    let rc = unsafe { kevent(kq, ev, 1, std::ptr::null_mut(), 0, std::ptr::null()) };
    ensure!(
        rc >= 0,
        "kevent register failed: {}",
        std::io::Error::last_os_error()
    );
    Ok(())
}

fn log(message: &str) {
    eprintln!("{} {message}", cf::format_date(cf::now_unix()));
}
