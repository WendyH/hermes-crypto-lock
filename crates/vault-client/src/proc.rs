//! Process hardening: core dumps, anti-debug (opt-in), panic hook.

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
