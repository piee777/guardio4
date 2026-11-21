use super::PlatformMemoryBackend;
use crate::error::SecurityError;

/// macOS (Darwin) platform memory backend utilizing POSIX `mmap`, `munmap`, `mprotect`,
/// `mlock`, Apple `madvise(MADV_NOCORE)`, and `sysctl(KERN_PROC_PID)` anti-debugging.
pub struct MacOsPlatform;

impl PlatformMemoryBackend for MacOsPlatform {
    fn allocate_guarded_pages(size: usize) -> Result<*mut u8, SecurityError> {
        let page_size = Self::get_page_size();
        if size == 0 || !size.is_multiple_of(page_size) {
            return Err(SecurityError::MemoryAllocationFailure(
                "Allocation length must be non-zero and an exact multiple of the system page size"
                    .into(),
            ));
        }

        // SAFETY:
        // 1. mmap is invoked with MAP_ANON | MAP_PRIVATE, fd=-1, offset=0.
        // 2. size is verified to be non-zero and page-aligned.
        // 3. Return value is verified against MAP_FAILED.
        unsafe {
            let p = libc::mmap(
                std::ptr::null_mut(),
                size,
                libc::PROT_NONE,
                libc::MAP_PRIVATE | libc::MAP_ANON,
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

        // SAFETY: ptr points to valid mapped pages, verified page-aligned.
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

        // SAFETY: mprotect PROT_NONE strips access permissions on Darwin.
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

        // SAFETY: mprotect PROT_READ | PROT_WRITE enables access.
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
        // SAFETY: libc::mlock locks memory into physical RAM on macOS.
        unsafe {
            let res = libc::mlock(ptr as *const libc::c_void, size);
            if res != 0 {
                return Err(SecurityError::MemoryLockFailure(format!(
                    "mlock failed: {}",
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
        // macOS does not support Linux MADV_DONTDUMP.
        // On BSD/Darwin systems, MADV_NOCORE (value 8) requests core dump exclusion.
        const MADV_NOCORE: libc::c_int = 8;
        unsafe {
            let res = libc::madvise(ptr as *mut libc::c_void, size, MADV_NOCORE);
            if res != 0 {
                let err = std::io::Error::last_os_error();
                eprintln!("[!] Warning: macOS madvise(MADV_NOCORE) returned: {err}");
            }
            Ok(())
        }
    }

    fn is_debugger_attached() -> bool {
        // Apple Technical Q&A QA1361: Detecting the Debugger via sysctl KERN_PROC_PID
        const P_TRACED: libc::c_int = 0x00000800;
        let mut mib: [libc::c_int; 4] = [
            libc::CTL_KERN,
            libc::KERN_PROC,
            libc::KERN_PROC_PID,
            unsafe { libc::getpid() },
        ];
        let mut size: libc::size_t = 0;

        // Query size requirement
        let res = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                4,
                std::ptr::null_mut(),
                &mut size,
                std::ptr::null_mut(),
                0,
            )
        };
        if res != 0 || size < 36 {
            return false;
        }

        let mut buffer = vec![0u8; size];
        let res = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                4,
                buffer.as_mut_ptr() as *mut libc::c_void,
                &mut size,
                std::ptr::null_mut(),
                0,
            )
        };
        if res != 0 || buffer.len() < 36 {
            return false;
        }

        // In macOS Darwin `struct kinfo_proc`:
        // `kp_proc` (`struct extern_proc`) contains:
        // - `p_un`: 16 bytes
        // - `p_vmspace`: 8 bytes
        // - `p_sigacts`: 8 bytes
        // Total offset to `p_flag: i32` is 32 bytes.
        let p_flag = i32::from_ne_bytes([buffer[32], buffer[33], buffer[34], buffer[35]]);
        (p_flag & P_TRACED) != 0
    }

    fn get_page_size() -> usize {
        // SAFETY: sysconf(_SC_PAGESIZE) is an infallible POSIX query.
        unsafe {
            let sz = libc::sysconf(libc::_SC_PAGESIZE);
            if sz > 0 { sz as usize } else { 4096 }
        }
    }

    fn harden_process() {
        // On macOS, PT_DENY_ATTACH (31) prohibits ptrace attachment.
        const PT_DENY_ATTACH: libc::c_int = 31;
        unsafe {
            unsafe extern "C" {
                fn ptrace(
                    request: libc::c_int,
                    pid: libc::pid_t,
                    addr: *mut libc::c_char,
                    data: libc::c_int,
                ) -> libc::c_int;
            }
            let _ = ptrace(PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0);
        }
    }
}
