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

/// Whether this process runs with an elevated (administrator) token.
///
/// Used by the broker: a broker started from an elevated shell creates its
/// named pipe with a DACL that the ordinary Hermes process cannot open, so
/// every `key_cmd` fails with `os error 5` while `hcl token` typed into the
/// same elevated console works. Refusing to start elevated is the cheap fix;
/// the alternative is a pipe DACL, which tokio's named-pipe API cannot set.
#[cfg(windows)]
#[allow(unsafe_code)]
pub fn is_elevated() -> bool {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    // SAFETY: every handle is closed on the path out; the information buffer
    // is a correctly sized `TOKEN_ELEVATION` and the length is passed with it.
    unsafe {
        let mut token: windows_sys::Win32::Foundation::HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut returned = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            (&mut elevation as *mut TOKEN_ELEVATION).cast(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut returned,
        );
        CloseHandle(token);
        ok != 0 && elevation.TokenIsElevated != 0
    }
}

#[cfg(not(windows))]
pub fn is_elevated() -> bool {
    false
}

/// Whether a process with this pid is still running.
///
/// A discovery file outlives a killed broker; reporting its stale pid as
/// "running" is exactly the kind of lie that made `status` useless.
#[cfg(windows)]
#[allow(unsafe_code)]
pub fn process_alive(pid: u32) -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, WAIT_TIMEOUT};
    use windows_sys::Win32::System::Threading::{
        OpenProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE,
    };

    if pid == 0 {
        return false;
    }
    // SAFETY: the handle is closed on every path; the wait only inspects it.
    unsafe {
        let handle = OpenProcess(PROCESS_SYNCHRONIZE, 0, pid);
        if handle.is_null() {
            return false;
        }
        let state = WaitForSingleObject(handle, 0);
        CloseHandle(handle);
        state == WAIT_TIMEOUT
    }
}

#[cfg(unix)]
pub fn process_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    // A child we spawned and never reaped stays a zombie, and `kill(pid, 0)`
    // succeeds for a zombie. That made `--ensure` wait the whole budget for a
    // broker that had already exited (seen on the CI runner).
    #[cfg(target_os = "linux")]
    if let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        if let Some((_, rest)) = stat.rsplit_once(')') {
            if rest.trim_start().starts_with('Z') {
                return false;
            }
        }
    }
    // SAFETY: signal 0 performs the permission/existence check only.
    unsafe { libc::kill(pid as i32, 0) == 0 }
}

#[cfg(not(any(unix, windows)))]
pub fn process_alive(_pid: u32) -> bool {
    false
}

/// Human-readable integrity level of this process: `elevated` or `medium`.
pub fn integrity() -> &'static str {
    if is_elevated() {
        "elevated"
    } else {
        "medium"
    }
}

/// Starts a detached process without leaking the caller's handles.
///
/// `std::process::Command` always passes `bInheritHandles = TRUE` when it has
/// to install NUL std handles. The child then inherits *every* inheritable
/// handle, including Hermes' `key_cmd` stdout/stderr pipe: the broker keeps
/// the write end open, `subprocess.run(capture_output=True)` never sees EOF,
/// and the turn dies at the 15 s timeout — even though the token was printed.
/// `CreateProcessW` with `bInheritHandles = FALSE` is the only way to stop that.
#[cfg(windows)]
#[allow(unsafe_code)]
pub fn spawn_detached(exe: &std::path::Path, args: &[String]) -> std::io::Result<u32> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        CreateProcessW, CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW, DETACHED_PROCESS,
        PROCESS_INFORMATION, STARTUPINFOW,
    };

    fn push_quoted(line: &mut Vec<u16>, value: &std::ffi::OsStr) {
        let text = value.to_string_lossy();
        let needs_quotes = text.is_empty() || text.contains([' ', '\t', '"']);
        if needs_quotes {
            line.push(b'"' as u16);
        }
        let mut backslashes = 0usize;
        for ch in text.chars() {
            match ch {
                '\\' => backslashes += 1,
                '"' => {
                    // Double the preceding backslashes, then escape the quote.
                    for _ in 0..backslashes * 2 + 1 {
                        line.push(b'\\' as u16);
                    }
                    line.push(b'"' as u16);
                    backslashes = 0;
                }
                _ => {
                    for _ in 0..backslashes {
                        line.push(b'\\' as u16);
                    }
                    backslashes = 0;
                    let mut buffer = [0u16; 2];
                    for unit in ch.encode_utf16(&mut buffer) {
                        line.push(*unit);
                    }
                }
            }
        }
        for _ in 0..backslashes {
            line.push(b'\\' as u16);
        }
        if needs_quotes {
            line.push(b'"' as u16);
        }
    }

    let mut line: Vec<u16> = Vec::new();
    push_quoted(&mut line, exe.as_os_str());
    for arg in args {
        line.push(b' ' as u16);
        push_quoted(&mut line, std::ffi::OsStr::new(arg));
    }
    line.push(0);

    // SAFETY: the command line is NUL-terminated and stays alive for the call;
    // the two returned handles are closed immediately.
    unsafe {
        let mut startup: STARTUPINFOW = std::mem::zeroed();
        startup.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
        let mut process: PROCESS_INFORMATION = std::mem::zeroed();
        let created = CreateProcessW(
            std::ptr::null(),
            line.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            0, // bInheritHandles = FALSE: the whole point
            DETACHED_PROCESS | CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP,
            std::ptr::null(),
            std::ptr::null(),
            &startup,
            &mut process,
        );
        if created == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let pid = process.dwProcessId;
        CloseHandle(process.hThread);
        CloseHandle(process.hProcess);
        Ok(pid)
    }
}

#[cfg(not(windows))]
pub fn spawn_detached(exe: &std::path::Path, args: &[String]) -> std::io::Result<u32> {
    use std::process::{Command, Stdio};
    let child = Command::new(exe)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    Ok(child.id())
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
        let locked =
            unsafe { VirtualLock(buffer.as_ptr().cast::<core::ffi::c_void>(), buffer.len()) != 0 };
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
