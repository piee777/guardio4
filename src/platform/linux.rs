use super::PlatformMemoryBackend;
use crate::error::SecurityError;

/// Linux platform memory backend utilizing POSIX `mmap`, `munmap`, `mprotect`, `mlock`,
/// Linux-specific `MADV_DONTDUMP`, and procfs `/proc/self/status` anti-debugging.
pub struct LinuxPlatform;

impl PlatformMemoryBackend for LinuxPlatform {
    fn allocate_guarded_pages(size: usize) -> Result<*mut u8, SecurityError> {
        let page_size = Self::get_page_size();
        if size == 0 || !size.is_multiple_of(page_size) {
            return Err(SecurityError::MemoryAllocationFailure(
                "Allocation length must be non-zero and an exact multiple of the system page size"
                    .into(),
            ));
        }

        // SAFETY:
        // 1. mmap is invoked with MAP_ANONYMOUS | MAP_PRIVATE, fd=-1, offset=0.
        // 2. size is verified above to be > 0 and page-aligned.
        // 3. Return value is rigorously verified against MAP_FAILED.
        unsafe {
            let p = libc::mmap(
                std::ptr::null_mut(),
                size,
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
    }

    fn free_guarded_pages(ptr: *mut u8, size: usize) -> Result<(), SecurityError> {
        if ptr.is_null() || size == 0 {
            return Ok(());
        }

        let page_size = Self::get_page_size();
        if !(ptr as usize).is_multiple_of(page_size) || !size.is_multiple_of(page_size) {
            return Err(SecurityError::MemoryAllocationFailure(
                "Pointer and length must be page-aligned for munmap".into(),
            ));
        }

        // SAFETY:
        // 1. ptr and size are verified to be non-null, > 0, and page-aligned.
        // 2. ptr points to a previously allocated contiguous virtual memory region.
        unsafe {
            let res = libc::munmap(ptr as *mut libc::c_void, size);
            if res != 0 {
                return Err(SecurityError::MemoryAllocationFailure(
                    std::io::Error::last_os_error().to_string(),
                ));
            }
            Ok(())
        }
    }

    fn mprotect_none(ptr: *mut u8, size: usize) -> Result<(), SecurityError> {
        if ptr.is_null() || size == 0 {
            return Err(SecurityError::ProtectionTransitionFailure(
                "Pointer cannot be null and length must be greater than zero".into(),
            ));
        }

        // SAFETY: mprotect with PROT_NONE strips all read/write/exec permissions.
        unsafe {
            let res = libc::mprotect(ptr as *mut libc::c_void, size, libc::PROT_NONE);
            if res != 0 {
                return Err(SecurityError::ProtectionTransitionFailure(
                    std::io::Error::last_os_error().to_string(),
                ));
            }
            Ok(())
        }
    }

    fn mprotect_read_write(ptr: *mut u8, size: usize) -> Result<(), SecurityError> {
        if ptr.is_null() || size == 0 {
            return Err(SecurityError::ProtectionTransitionFailure(
                "Pointer cannot be null and length must be greater than zero".into(),
            ));
        }

        // SAFETY: mprotect with PROT_READ | PROT_WRITE enables read and write access.
        unsafe {
            let res = libc::mprotect(
                ptr as *mut libc::c_void,
                size,
                libc::PROT_READ | libc::PROT_WRITE,
            );
            if res != 0 {
                return Err(SecurityError::ProtectionTransitionFailure(
                    std::io::Error::last_os_error().to_string(),
                ));
            }
            Ok(())
        }
    }

    fn lock_memory(ptr: *mut u8, size: usize) -> Result<(), SecurityError> {
        // SAFETY: libc::mlock locks the specified range of pages in RAM.
        unsafe {
            let res = libc::mlock(ptr as *const libc::c_void, size);
            if res != 0 {
                return Err(SecurityError::MemoryLockFailure(format!(
                    "mlock failed: {} (check RLIMIT_MEMLOCK)",
                    std::io::Error::last_os_error()
                )));
            }
            Ok(())
        }
    }

    fn unlock_memory(ptr: *mut u8, size: usize) -> Result<(), SecurityError> {
        // SAFETY: libc::munlock safely releases pinned physical pages.
        unsafe {
            let res = libc::munlock(ptr as *const libc::c_void, size);
            if res != 0 {
                let err = std::io::Error::last_os_error();
                eprintln!("[!] Warning: munlock failed: {err}");
            }
            Ok(())
        }
    }

    fn exclude_from_core_dump(ptr: *mut u8, size: usize) -> Result<(), SecurityError> {
        // SAFETY: libc::madvise with MADV_DONTDUMP excludes memory range from core dumps on Linux.
        unsafe {
            let res = libc::madvise(ptr as *mut libc::c_void, size, libc::MADV_DONTDUMP);
            if res != 0 {
                return Err(SecurityError::MemoryLockFailure(format!(
                    "madvise(MADV_DONTDUMP) failed: {}",
                    std::io::Error::last_os_error()
                )));
            }
            Ok(())
        }
    }

    fn is_debugger_attached() -> bool {
        if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                if line.starts_with("TracerPid:") {
                    let parts: Vec<&str> = line.split_whitespace().collect();
                    if parts.len() >= 2
                        && let Ok(pid) = parts[1].parse::<u32>()
                        && pid != 0
                    {
                        return true;
                    }
                }
            }
        }
        false
    }

    fn get_page_size() -> usize {
        // SAFETY: sysconf(_SC_PAGESIZE) is an infallible POSIX query.
        unsafe {
            let sz = libc::sysconf(libc::_SC_PAGESIZE);
            if sz > 0 { sz as usize } else { 4096 }
        }
    }

    fn harden_process() {
        // SAFETY: PR_SET_DUMPABLE with 0 disables core dumps and ptrace attachment on Linux.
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
}
