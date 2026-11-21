use super::PlatformMemoryBackend;
use crate::error::SecurityError;

use windows_sys::Win32::Foundation::GetLastError;
use windows_sys::Win32::System::Diagnostics::Debug::{
    CheckRemoteDebuggerPresent, IsDebuggerPresent,
};
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_NOACCESS, PAGE_READWRITE, VirtualAlloc, VirtualFree,
    VirtualLock, VirtualProtect, VirtualUnlock,
};
use windows_sys::Win32::System::SystemInformation::{GetSystemInfo, SYSTEM_INFO};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

/// Windows platform memory backend utilizing Win32 `VirtualAlloc`, `VirtualFree`,
/// `VirtualProtect`, `VirtualLock`, and `IsDebuggerPresent` / `CheckRemoteDebuggerPresent`.
pub struct WindowsPlatform;

impl PlatformMemoryBackend for WindowsPlatform {
    fn allocate_guarded_pages(size: usize) -> Result<*mut u8, SecurityError> {
        let page_size = Self::get_page_size();
        if size == 0 || !size.is_multiple_of(page_size) {
            return Err(SecurityError::MemoryAllocationFailure(
                "Allocation length must be non-zero and an exact multiple of the system page size"
                    .into(),
            ));
        }

        // SAFETY: VirtualAlloc reserves and commits pages with PAGE_NOACCESS (guard state).
        unsafe {
            let ptr = VirtualAlloc(
                std::ptr::null_mut(),
                size,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_NOACCESS,
            );
            if ptr.is_null() {
                let err = GetLastError();
                return Err(SecurityError::MemoryAllocationFailure(format!(
                    "VirtualAlloc failed with Win32 error code: {err}"
                )));
            }
            Ok(ptr as *mut u8)
        }
    }

    fn free_guarded_pages(ptr: *mut u8, size: usize) -> Result<(), SecurityError> {
        if ptr.is_null() || size == 0 {
            return Ok(());
        }

        let page_size = Self::get_page_size();
        if !(ptr as usize).is_multiple_of(page_size) || !size.is_multiple_of(page_size) {
            return Err(SecurityError::MemoryAllocationFailure(
                "Pointer and length must be page-aligned for VirtualFree".into(),
            ));
        }

        // SAFETY: In Win32, when using MEM_RELEASE, dwSize must strictly be 0.
        unsafe {
            let res = VirtualFree(ptr as *mut _, 0, MEM_RELEASE);
            if res == 0 {
                let err = GetLastError();
                return Err(SecurityError::MemoryAllocationFailure(format!(
                    "VirtualFree failed with Win32 error code: {err}"
                )));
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

        // SAFETY: VirtualProtect sets page permission to PAGE_NOACCESS.
        unsafe {
            let mut old_protect = 0;
            let res = VirtualProtect(ptr as *mut _, size, PAGE_NOACCESS, &mut old_protect);
            if res == 0 {
                let err = GetLastError();
                return Err(SecurityError::ProtectionTransitionFailure(format!(
                    "VirtualProtect(PAGE_NOACCESS) failed with Win32 error code: {err}"
                )));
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

        // SAFETY: VirtualProtect sets page permission to PAGE_READWRITE.
        unsafe {
            let mut old_protect = 0;
            let res = VirtualProtect(ptr as *mut _, size, PAGE_READWRITE, &mut old_protect);
            if res == 0 {
                let err = GetLastError();
                return Err(SecurityError::ProtectionTransitionFailure(format!(
                    "VirtualProtect(PAGE_READWRITE) failed with Win32 error code: {err}"
                )));
            }
            Ok(())
        }
    }

    fn lock_memory(ptr: *mut u8, size: usize) -> Result<(), SecurityError> {
        // SAFETY: VirtualLock locks memory into physical RAM (working set).
        unsafe {
            let res = VirtualLock(ptr as *mut _, size);
            if res == 0 {
                let err = GetLastError();
                // ERROR_WORKING_SET_QUOTA = 1453 (0x5AD)
                if err == 1453 {
                    return Err(SecurityError::MemoryAllocationFailure(format!(
                        "VirtualLock failed: process working set quota exceeded (Win32 error {err})"
                    )));
                }
                return Err(SecurityError::MemoryLockFailure(format!(
                    "VirtualLock failed with Win32 error code: {err}"
                )));
            }
            Ok(())
        }
    }

    fn unlock_memory(ptr: *mut u8, size: usize) -> Result<(), SecurityError> {
        // SAFETY: VirtualUnlock releases memory from the working set.
        unsafe {
            let res = VirtualUnlock(ptr as *mut _, size);
            if res == 0 {
                let err = GetLastError();
                eprintln!("[!] Warning: VirtualUnlock failed: error code {err}");
            }
            Ok(())
        }
    }

    fn exclude_from_core_dump(_ptr: *mut u8, _size: usize) -> Result<(), SecurityError> {
        // Note: Windows does not provide a direct per-page equivalent to Linux MADV_DONTDUMP.
        // Process crash dumps on Windows are managed at the MiniDumpWriteDump callback level.
        // Safely return Ok(()); callers must be aware of this structural boundary.
        Ok(())
    }

    fn is_debugger_attached() -> bool {
        // SAFETY: Infallible Win32 APIs for detecting local and remote debuggers.
        unsafe {
            if IsDebuggerPresent() != 0 {
                return true;
            }
            let mut is_remote = 0;
            let h_proc = GetCurrentProcess();
            if CheckRemoteDebuggerPresent(h_proc, &mut is_remote) != 0 && is_remote != 0 {
                return true;
            }
            false
        }
    }

    fn get_page_size() -> usize {
        // SAFETY: GetSystemInfo queries system hardware properties without side effects.
        unsafe {
            let mut sys_info: SYSTEM_INFO = std::mem::zeroed();
            GetSystemInfo(&mut sys_info);
            let sz = sys_info.dwPageSize as usize;
            if sz > 0 { sz } else { 4096 }
        }
    }

    fn harden_process() {
        // Windows does not have PR_SET_DUMPABLE.
        // Process mitigation policies can be applied via SetProcessMitigationPolicy if needed.
    }
}
