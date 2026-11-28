//! Process hardening: core dumps, anti-debug (opt-in), core-dump-free panics.
//!
//! Every routine here is best-effort by design: a host that forbids the call
//! (a locked-down Windows Server without `SeLockMemoryPrivilege`, a kernel
//! without `RLIMIT_CORE`) must still get its secrets. Failures are logged at
//! `debug` and never abort the delivery.

/// Applies the platform protections available in this build.
pub fn harden() {
    disable_core_dumps();
    #[cfg(feature = "anti-debug")]
    anti_debug();
}

pub fn install_panic_hook() {
    std::panic::set_hook(Box::new(|info| {
        // Never touch stdout here: the panic path must not emit a partial JSON object.
        tracing::error!(panic = %info, "process panicked");
    }));
}

fn disable_core_dumps() {
    #[cfg(unix)]
    {
        // SAFETY: setrlimit is called with a fully initialized struct and no
        // pointers into Rust memory; failure is ignored intentionally.
        unsafe {
            let limit = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            libc::setrlimit(libc::RLIMIT_CORE, &limit);
        }
    }
    #[cfg(windows)]
    {
        // SAFETY: SetErrorMode takes a bitmask only.
        unsafe {
            windows_sys::Win32::System::Diagnostics::Debug::SetErrorMode(0x0002);
        }
    }
}

/// Pins a buffer's pages into physical memory so the plaintext is not paged to
/// swap while it is alive (`mlock` / `VirtualLock`).
///
/// Returns `false` when the platform or the process privileges refuse the call;
/// the caller keeps the buffer either way. `secrecy` and `zeroize` still wipe it
/// on drop, so a refused lock costs only the swap guarantee.
#[cfg(feature = "mem-lock")]
pub fn lock_pages(buffer: &[u8]) -> bool {
    #[cfg(unix)]
    {
        // SAFETY: the pointer and length describe a live slice for the duration
        // of the call; mlock only pins pages that are already mapped.
        let locked =
            unsafe { libc::mlock(buffer.as_ptr().cast::<libc::c_void>(), buffer.len()) } == 0;
        if !locked {
            tracing::debug!("mlock refused; the buffer stays pageable");
        }
        locked
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Memory::VirtualLock;
        // SAFETY: same contract as mlock; the slice outlives the call.
        let locked = unsafe {
            VirtualLock(buffer.as_ptr().cast::<core::ffi::c_void>(), buffer.len()) != 0
        };
        if !locked {
            tracing::debug!("VirtualLock refused; the buffer stays pageable");
        }
        locked
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = buffer;
        false
    }
}

/// Releases pages pinned by [`lock_pages`]; safe to call when the lock failed.
#[cfg(feature = "mem-lock")]
pub fn unlock_pages(buffer: &[u8]) {
    #[cfg(unix)]
    {
        // SAFETY: mirrors `lock_pages`; munlock tolerates never-locked ranges.
        unsafe {
            libc::munlock(buffer.as_ptr().cast::<libc::c_void>(), buffer.len());
        }
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Memory::VirtualUnlock;
        // SAFETY: mirrors `lock_pages`; unlocking a never-locked range is a no-op.
        unsafe {
            VirtualUnlock(buffer.as_ptr().cast::<core::ffi::c_void>(), buffer.len());
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = buffer;
    }
}

#[cfg(feature = "anti-debug")]
fn anti_debug() {
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Diagnostics::Debug::{
            CheckRemoteDebuggerPresent, IsDebuggerPresent,
        };
        use windows_sys::Win32::System::Threading::GetCurrentProcess;
        // SAFETY: both calls are read-only queries on the current process.
        unsafe {
            if IsDebuggerPresent() != 0 {
                std::process::exit(1);
            }
            let mut present = 0;
            if CheckRemoteDebuggerPresent(GetCurrentProcess(), &mut present) != 0 && present != 0 {
                std::process::exit(1);
            }
        }
    }
    #[cfg(target_os = "linux")]
    {
        // SAFETY: prctl(PR_SET_DUMPABLE, 0) clears the dumpable flag.
        unsafe {
            libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
        }
    }
    #[cfg(target_os = "macos")]
    {
        // SAFETY: ptrace with PT_DENY_ATTACH takes no user pointer.
        unsafe {
            libc::ptrace(libc::PT_DENY_ATTACH, 0, std::ptr::null_mut::<u8>(), 0);
        }
    }
}

#[cfg(all(test, feature = "mem-lock"))]
mod tests {
    use super::*;

    #[test]
    fn locking_is_best_effort_and_reversible() {
        let buffer = vec![7u8; 4096];
        let locked = lock_pages(&buffer);
        unlock_pages(&buffer);
        // Whether the kernel or the privileges allow the lock is environment
        // dependent; what must hold is that neither call touches the bytes and
        // that a refused lock is reported instead of panicking.
        assert_eq!(buffer, vec![7u8; 4096]);
        let _ = locked;
    }

    #[test]
    fn an_empty_buffer_is_accepted() {
        let empty: [u8; 0] = [];
        let _ = lock_pages(&empty);
        unlock_pages(&empty);
    }
}
