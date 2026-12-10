//! The reconciler. It sleeps in `kevent()` — no polling — and wakes only when
//! amfid exits (so a fresh amfid gets the gate byte again) or the config file
//! changes (so edits take effect). amfid is launch-on-demand with pressured
//! exit, so each new instance starts with the gate at zero; re-poking it on
//! NOTE_EXIT effectively pins a poked amfid.

use crate::amfid::find;
use crate::config;
use crate::sys::*;
use crate::{apply, codesign};
use libc::{
    EVFILT_PROC, EVFILT_VNODE,
    EV_ADD, EV_CLEAR, EV_ENABLE, NOTE_ATTRIB, NOTE_DELETE, NOTE_EXIT,
    NOTE_EXTEND, NOTE_RENAME, NOTE_REVOKE, NOTE_WRITE, O_EVTONLY, kevent, kqueue,
};
use std::ffi::CStr;
use crate::config::Configuration;

pub fn run() -> anyhow::Result<()> {
    anyhow::ensure!(is_root(), "the daemon must run as root");
    log::info!("daemon starting");

    config::ensure_dir()?;
    let mut last_req: Option<String> = None;
    let mut last_pid: i32 = -1;
    reconcile(true, &mut last_req, &mut last_pid);

    let kq = unsafe { kqueue() };
    anyhow::ensure!(
        kq >= 0,
        "kqueue() failed: {}",
        std::io::Error::last_os_error()
    );

    let mut cfg_fd = open_evtonly(config::C_DIR)?;
    watch_vnode(kq, cfg_fd)?;
    if let Some(pid) = find() {
        watch_proc(kq, pid)?;
    }

    loop {
        let mut ev = kevent {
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
            anyhow::bail!("kevent() failed: {}", std::io::Error::last_os_error());
        }
        if n == 0 {
            continue;
        }

        match ev.filter {
            EVFILT_PROC if ev.fflags & NOTE_EXIT != 0 => {
                log::info!("amfid exited; re-asserting policy");
                // amfid is fresh; adopt without restarting it (a restart here
                // would loop against this very handler).
                reconcile(false, &mut last_req, &mut last_pid);
                if let Some(pid) = find() {
                    let _ = watch_proc(kq, pid); // re-arm on the new amfid
                }
            }
            EVFILT_VNODE => {
                log::info!("config changed; re-asserting policy");
                // cfprefsd replaces the file by rename, so the fd goes stale.
                if ev.fflags & (NOTE_DELETE | NOTE_RENAME | NOTE_REVOKE) != 0 {
                    unsafe { libc::close(cfg_fd) };
                    if config::ensure_dir().is_ok()
                        && let Ok(fd) = open_evtonly(config::C_DIR)
                    {
                        cfg_fd = fd;
                        let _ = watch_vnode(kq, cfg_fd);
                    }
                }
                reconcile(true, &mut last_req, &mut last_pid);
            }
            _ => {}
        }
    }
}

/// Apply the current policy unless amfid already holds it (same requirement,
/// same amfid). `restart` lets a stuck, stably-running amfid be restarted; it is
/// false on the amfid-exit path, where amfid is already fresh.
fn reconcile(restart: bool, last_req: &mut Option<String>, last_pid: &mut i32) {
    let config = Configuration::load();
    let clauses = config.requirements();
    let req = match codesign::compile_requirement(&clauses) {
        Ok(r) => r,
        Err(e) => return log::error!("cannot compile requirement: {e}"),
    };
    if last_req.as_ref() == Some(&req) && find() == Some(*last_pid) {
        return; // amfid already holds the current policy
    }
    let result = if restart {
        apply::apply(config)
    } else {
        apply::reassert(config)
    };
    match result {
        Ok(a) => {
            *last_req = Some(req);
            *last_pid = a.amfid_pid;
            log::info!(
                "policy applied: {} clauses, amfid pid {}",
                a.clause_count,
                a.amfid_pid
            );
        }
        Err(e) => log::error!("apply failed: {e}"),
    }
}

fn open_evtonly(path: &CStr) -> anyhow::Result<i32> {
    let fd = unsafe { libc::open(path.as_ptr(), O_EVTONLY) };
    anyhow::ensure!(
        fd >= 0,
        "cannot open {path:?} to watch: {}",
        std::io::Error::last_os_error()
    );
    Ok(fd)
}

fn watch_vnode(kq: i32, fd: i32) -> anyhow::Result<()> {
    let ev = kevent {
        ident: fd as usize,
        filter: EVFILT_VNODE,
        flags: EV_ADD | EV_CLEAR,
        fflags: NOTE_WRITE | NOTE_DELETE | NOTE_RENAME | NOTE_EXTEND | NOTE_ATTRIB | NOTE_REVOKE,
        data: 0,
        udata: std::ptr::null_mut(),
    };
    register(kq, &ev)
}

fn watch_proc(kq: i32, pid: i32) -> anyhow::Result<()> {
    let ev = kevent {
        ident: pid as usize,
        filter: EVFILT_PROC,
        flags: EV_ADD | EV_CLEAR | EV_ENABLE,
        fflags: NOTE_EXIT,
        data: 0,
        udata: std::ptr::null_mut(),
    };
    register(kq, &ev)
}

fn register(kq: i32, ev: &kevent) -> anyhow::Result<()> {
    let rc = unsafe { kevent(kq, ev, 1, std::ptr::null_mut(), 0, std::ptr::null()) };
    anyhow::ensure!(
        rc >= 0,
        "kevent register failed: {}",
        std::io::Error::last_os_error()
    );
    Ok(())
}
