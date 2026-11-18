use crate::error::SecurityError;

/// Policy controlling physical memory locking (`mlock`) behavior.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LockPolicy {
    /// In `Strict` mode, container creation fails immediately if `mlock` fails
    /// (e.g. `RLIMIT_MEMLOCK` limit exceeded or missing `CAP_IPC_LOCK`).
    #[default]
    Strict,

    /// In `BestEffort` mode, a warning is emitted if `mlock` fails, and execution
    /// continues without physical memory pinning.
    BestEffort,
}

/// Returns the system virtual memory page size in bytes (typically 4096 on x86_64).
pub fn get_system_page_size() -> usize {
    #[cfg(unix)]
    // SAFETY: sysconf(_SC_PAGESIZE) is an infallible POSIX query taking no pointers.
    unsafe {
        let sz = libc::sysconf(libc::_SC_PAGESIZE);
        if sz > 0 { sz as usize } else { 4096 }
    }
    #[cfg(not(unix))]
    {
        4096
    }
}

/// Platform capability query: indicates whether hardware MMU guard pages and `mprotect` are supported.
pub fn is_guard_pages_supported() -> bool {
    cfg!(unix)
}

/// Platform capability query: indicates whether `MADV_DONTDUMP` core dump masking is supported.
pub fn is_dontdump_supported() -> bool {
    cfg!(target_os = "linux")
}

/// Platform capability query: indicates whether physical memory pinning (`mlock`) is supported.
pub fn is_memlock_supported() -> bool {
    cfg!(unix) || cfg!(windows)
}

/// Allocates an anonymous virtual memory region where all pages default to `PROT_NONE`.
pub fn allocate_guarded_pages(total_len: usize) -> Result<*mut u8, SecurityError> {
    let page_size = get_system_page_size();
    if total_len == 0 || !total_len.is_multiple_of(page_size) {
        return Err(SecurityError::MemoryAllocationFailure(
            "Allocation length must be non-zero and an exact multiple of the system page size"
                .into(),
        ));
    }

    #[cfg(unix)]
    // SAFETY:
    // 1. mmap is invoked with MAP_ANONYMOUS | MAP_PRIVATE, fd=-1, offset=0.
    // 2. total_len is verified above to be > 0 and page-aligned.
    // 3. Return value is rigorously verified against MAP_FAILED before returning pointer.
    unsafe {
        let p = libc::mmap(
            std::ptr::null_mut(),
            total_len,
            libc::PROT_NONE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        );
        if p == libc::MAP_FAILED {
            return Err(SecurityError::MemoryAllocationFailure(
                std::io::Error::last_os_error().to_string(),
            ));
        }
        Ok(p as *mut u8)
    }

    #[cfg(not(unix))]
    {
        let _ = total_len;
        Err(SecurityError::UnsupportedPlatform(
            "Hardware MMU guard pages via mmap are not supported on this platform".into(),
        ))
    }
}

/// Releases a virtual memory region previously allocated via `allocate_guarded_pages`.
pub fn deallocate_guarded_pages(ptr: *mut u8, total_len: usize) -> Result<(), SecurityError> {
    if ptr.is_null() || total_len == 0 {
        return Ok(());
    }

    let page_size = get_system_page_size();
    if !(ptr as usize).is_multiple_of(page_size) || !total_len.is_multiple_of(page_size) {
        return Err(SecurityError::MemoryAllocationFailure(
            "Pointer and length must be page-aligned for munmap".into(),
        ));
    }

    #[cfg(unix)]
    // SAFETY:
    // 1. ptr and total_len are verified to be non-null, > 0, and page-aligned.
    // 2. ptr points to a previously allocated contiguous virtual memory region.
    unsafe {
        let res = libc::munmap(ptr as *mut libc::c_void, total_len);
        if res != 0 {
            return Err(SecurityError::MemoryAllocationFailure(
                std::io::Error::last_os_error().to_string(),
            ));
        }
        Ok(())
    }

    #[cfg(not(unix))]
    {
        let _ = (ptr, total_len);
        Err(SecurityError::UnsupportedPlatform(
            "munmap not supported on this platform".into(),
        ))
    }
}

/// Hardware protection transitions for virtual memory pages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PageProtection {
    /// Inaccessible: hardware MMU triggers SIGSEGV on any read/write/execute attempt.
    NoAccess,
    /// Read and Write access permitted.
    ReadWrite,
}

/// Changes the protection flags of a virtual memory page range.
pub fn set_page_protection(
    ptr: *mut u8,
    len: usize,
    prot: PageProtection,
) -> Result<(), SecurityError> {
    if ptr.is_null() || len == 0 {
        return Err(SecurityError::ProtectionTransitionFailure(
            "Pointer cannot be null and length must be greater than zero".into(),
        ));
    }

    let page_size = get_system_page_size();
    if !(ptr as usize).is_multiple_of(page_size) {
        return Err(SecurityError::ProtectionTransitionFailure(
            "Pointer must be page-aligned for mprotect".into(),
        ));
    }

    let aligned_len = match len.checked_add(page_size - 1) {
        Some(v) => (v / page_size) * page_size,
        None => {
            return Err(SecurityError::ProtectionTransitionFailure(
                "Integer overflow in page alignment calculation".into(),
            ));
        }
    };

    #[cfg(unix)]
    // SAFETY:
    // 1. ptr is page-aligned and verified non-null.
    // 2. aligned_len is computed using checked arithmetic to a non-zero multiple of page_size.
    // 3. Return code is checked: non-zero returns Err(ProtectionTransitionFailure).
    unsafe {
        let native_prot = match prot {
            PageProtection::NoAccess => libc::PROT_NONE,
            PageProtection::ReadWrite => libc::PROT_READ | libc::PROT_WRITE,
        };
        let res = libc::mprotect(ptr as *mut libc::c_void, aligned_len, native_prot);
        if res != 0 {
            return Err(SecurityError::ProtectionTransitionFailure(
                std::io::Error::last_os_error().to_string(),
            ));
        }
        Ok(())
    }

    #[cfg(not(unix))]
    {
        let _ = (ptr, aligned_len, prot);
        Err(SecurityError::UnsupportedPlatform(
            "mprotect not supported on this platform".into(),
        ))
    }
}

/// Pins a memory region in physical RAM and masks it from OS crash/core dumps.
pub fn lock_and_mask_memory(
    ptr: *const u8,
    len: usize,
    policy: LockPolicy,
) -> Result<(), SecurityError> {
    if len == 0 || ptr.is_null() {
        return Ok(());
    }

    #[cfg(unix)]
    // SAFETY:
    // 1. aligned_addr and aligned_len are computed from checked page-alignment arithmetic,
    //    guaranteeing page boundaries for mlock and madvise.
    // 2. libc::mlock and libc::madvise operate on valid memory within the process's address space.
    unsafe {
        let page_size = get_system_page_size();
        let addr = ptr as usize;
        let aligned_addr = addr & !(page_size - 1);
        let offset = addr - aligned_addr;
        let aligned_len = match offset
            .checked_add(len)
            .and_then(|v| v.checked_add(page_size - 1))
        {
            Some(v) => v & !(page_size - 1),
            None => {
                return Err(SecurityError::MemoryLockFailure(
                    "Integer overflow in memory alignment calculation".into(),
                ));
            }
        };

        let res = libc::mlock(aligned_addr as *const libc::c_void, aligned_len);
        if res != 0 {
            let err = std::io::Error::last_os_error();
            match policy {
                LockPolicy::Strict => {
                    return Err(SecurityError::MemoryLockFailure(format!(
                        "mlock failed: {} (check RLIMIT_MEMLOCK)",
                        err
                    )));
                }
                LockPolicy::BestEffort => {
                    eprintln!(
                        "[!] Warning: mlock failed ({}), running without RAM pinning.",
                        err
                    );
                }
            }
        }

        #[cfg(target_os = "linux")]
        {
            let res = libc::madvise(
                aligned_addr as *mut libc::c_void,
                aligned_len,
                libc::MADV_DONTDUMP,
            );
            if res != 0 && policy == LockPolicy::Strict {
                let err = std::io::Error::last_os_error();
                libc::munlock(aligned_addr as *const libc::c_void, aligned_len);
                return Err(SecurityError::MemoryLockFailure(format!(
                    "madvise(MADV_DONTDUMP) failed: {}",
                    err
                )));
            }
        }
    }

    #[cfg(windows)]
    // SAFETY: VirtualLock is invoked with valid non-null address and non-zero length.
    unsafe {
        extern "system" {
            fn VirtualLock(lpAddress: *mut libc::c_void, dwSize: usize) -> i32;
        }
        let res = VirtualLock(ptr as *mut libc::c_void, len);
        if res == 0 && policy == LockPolicy::Strict {
            return Err(SecurityError::MemoryLockFailure(
                "VirtualLock failed on Windows".into(),
            ));
        }
    }

    Ok(())
}

/// Unlocks a previously locked memory region.
pub fn unlock_memory(ptr: *const u8, len: usize) {
    if len == 0 || ptr.is_null() {
        return;
    }

    #[cfg(unix)]
    // SAFETY:
    // 1. Pointer and length are rounded to enclosing page boundaries.
    // 2. libc::munlock safely releases pinned physical pages.
    unsafe {
        let page_size = get_system_page_size();
        let addr = ptr as usize;
        let aligned_addr = addr & !(page_size - 1);
        let offset = addr - aligned_addr;
        let aligned_len = match offset
            .checked_add(len)
            .and_then(|v| v.checked_add(page_size - 1))
        {
            Some(v) => v & !(page_size - 1),
            None => return,
        };
        let res = libc::munlock(aligned_addr as *const libc::c_void, aligned_len);
        if res != 0 {
            let err = std::io::Error::last_os_error();
            eprintln!("[!] Warning: munlock failed: {err}");
        }
    }

    #[cfg(windows)]
    // SAFETY: VirtualUnlock releases memory previously locked via VirtualLock.
    unsafe {
        extern "system" {
            fn VirtualUnlock(lpAddress: *mut libc::c_void, dwSize: usize) -> i32;
        }
        let res = VirtualUnlock(ptr as *mut libc::c_void, len);
        if res == 0 {
            let err = std::io::Error::last_os_error();
            eprintln!("[!] Warning: VirtualUnlock failed: {err}");
        }
    }
}

/// Hardens the current process at the OS kernel scheduler level.
///
/// On Linux:
/// - Disables core dump generation (`PR_SET_DUMPABLE = 0`).
/// - Prohibits non-root tracers from reading `/proc/$PID/mem`.
pub fn harden_process() {
    #[cfg(target_os = "linux")]
    // SAFETY: PR_SET_DUMPABLE with 0 is an audited Linux kernel operation disabling core dumps
    // and ptrace attachment for unprivileged callers. It takes no pointer arguments.
    unsafe {
        let res = libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
        if res != 0 {
            eprintln!(
                "[!] Warning: prctl(PR_SET_DUMPABLE) failed: {}",
                std::io::Error::last_os_error()
            );
        }
    }
}
