use crate::error::SecurityError;

#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "linux")]
pub use linux::LinuxPlatform as CurrentPlatform;

#[cfg(target_os = "windows")]
pub mod windows;
#[cfg(target_os = "windows")]
pub use windows::WindowsPlatform as CurrentPlatform;

#[cfg(target_os = "macos")]
pub mod macos;
#[cfg(target_os = "macos")]
pub use macos::MacOsPlatform as CurrentPlatform;

#[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
pub mod fallback;
#[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
pub use fallback::FallbackPlatform as CurrentPlatform;

/// Strict Platform Abstraction Layer (PAL) memory and security backend contract.
pub(crate) trait PlatformMemoryBackend {
    /// Allocates an anonymous virtual memory region where all pages default to no access.
    fn allocate_guarded_pages(size: usize) -> Result<*mut u8, SecurityError>;

    /// Releases a virtual memory region previously allocated via `allocate_guarded_pages`.
    fn free_guarded_pages(ptr: *mut u8, size: usize) -> Result<(), SecurityError>;

    /// Modifies virtual memory page permissions to strip read, write, and execute permissions.
    fn mprotect_none(ptr: *mut u8, size: usize) -> Result<(), SecurityError>;

    /// Modifies virtual memory page permissions to enable read and write access.
    fn mprotect_read_write(ptr: *mut u8, size: usize) -> Result<(), SecurityError>;

    /// Pins a memory range into physical RAM, disabling disk swapfile paging.
    fn lock_memory(ptr: *mut u8, size: usize) -> Result<(), SecurityError>;

    /// Unpins a previously locked physical memory range.
    fn unlock_memory(ptr: *mut u8, size: usize) -> Result<(), SecurityError>;

    /// Requests that the operating system exclude the specified memory range from crash/core dumps.
    fn exclude_from_core_dump(ptr: *mut u8, size: usize) -> Result<(), SecurityError>;

    /// Queries the OS kernel to detect whether an interactive debugger or tracer is attached.
    fn is_debugger_attached() -> bool;

    /// Returns the system virtual memory page size in bytes.
    fn get_page_size() -> usize;

    /// Hardens the current process at the OS kernel scheduler level.
    fn harden_process();
}

/// Policy controlling physical memory locking (`mlock`) and keystore backend selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LockPolicy {
    /// In `Strict` mode, container creation fails immediately if `mlock` fails
    /// (e.g. quota limit exceeded or insufficient privileges).
    #[default]
    Strict,

    /// In `BestEffort` mode, a warning is emitted if memory pinning fails, and execution
    /// continues without physical memory pinning.
    BestEffort,

    /// In `RequireSecretMem` mode, container creation strictly requires the Linux
    /// `memfd_secret(2)` backend. On non-Linux platforms or when unavailable, container
    /// creation strictly fails immediately.
    RequireSecretMem,
}

/// Hardware protection transitions for virtual memory pages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PageProtection {
    /// Inaccessible: hardware MMU triggers a fault on any access attempt.
    NoAccess,
    /// Read and Write access permitted.
    ReadWrite,
}

/// Returns the system virtual memory page size in bytes (e.g. 4096 on x86_64, 16384 on Apple Silicon).
pub fn get_system_page_size() -> usize {
    CurrentPlatform::get_page_size()
}

/// Platform capability query: indicates whether hardware MMU guard pages and memory protection transitions are supported.
pub fn is_guard_pages_supported() -> bool {
    true
}

/// Platform capability query: indicates whether core dump masking is supported.
pub fn is_dontdump_supported() -> bool {
    cfg!(any(target_os = "linux", target_os = "macos"))
}

/// Platform capability query: indicates whether physical memory pinning is supported.
pub fn is_memlock_supported() -> bool {
    true
}

/// Queries the operating system to detect whether an interactive debugger or tracer is attached.
pub fn is_debugger_attached() -> bool {
    CurrentPlatform::is_debugger_attached()
}

/// Allocates an anonymous virtual memory region where all pages default to no access (`PROT_NONE` / `PAGE_NOACCESS`).
pub(crate) fn allocate_guarded_pages(total_len: usize) -> Result<*mut u8, SecurityError> {
    CurrentPlatform::allocate_guarded_pages(total_len)
}

/// Releases a virtual memory region previously allocated via `allocate_guarded_pages`.
pub(crate) fn deallocate_guarded_pages(
    ptr: *mut u8,
    total_len: usize,
) -> Result<(), SecurityError> {
    CurrentPlatform::free_guarded_pages(ptr, total_len)
}

/// Changes the protection flags of a virtual memory page range.
pub(crate) fn set_page_protection(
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

    match prot {
        PageProtection::NoAccess => CurrentPlatform::mprotect_none(ptr, aligned_len),
        PageProtection::ReadWrite => CurrentPlatform::mprotect_read_write(ptr, aligned_len),
    }
}

/// Pins a memory region in physical RAM and masks it from OS crash/core dumps.
pub(crate) fn lock_and_mask_memory(
    ptr: *const u8,
    len: usize,
    policy: LockPolicy,
) -> Result<(), SecurityError> {
    if len == 0 || ptr.is_null() {
        return Ok(());
    }

    #[cfg(not(target_os = "linux"))]
    if policy == LockPolicy::RequireSecretMem {
        return Err(SecurityError::UnsupportedPlatform(
            "memfd_secret is only available on Linux".into(),
        ));
    }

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

    let target_ptr = aligned_addr as *mut u8;

    if let Err(e) = CurrentPlatform::lock_memory(target_ptr, aligned_len) {
        match policy {
            LockPolicy::Strict | LockPolicy::RequireSecretMem => {
                return Err(e);
            }
            LockPolicy::BestEffort => {
                eprintln!(
                    "[!] Warning: memory locking failed ({}), running without RAM pinning.",
                    e
                );
            }
        }
    }

    if let Err(e) = CurrentPlatform::exclude_from_core_dump(target_ptr, aligned_len)
        && (policy == LockPolicy::Strict || policy == LockPolicy::RequireSecretMem)
    {
        let _ = CurrentPlatform::unlock_memory(target_ptr, aligned_len);
        return Err(e);
    }

    Ok(())
}

/// Unlocks a previously locked memory region.
pub(crate) fn unlock_memory(ptr: *const u8, len: usize) {
    if len == 0 || ptr.is_null() {
        return;
    }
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
    let _ = CurrentPlatform::unlock_memory(aligned_addr as *mut u8, aligned_len);
}

/// Hardens the current process at the OS kernel scheduler level.
pub fn harden_process() {
    CurrentPlatform::harden_process();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_platform_memory_primitives_strict_boundary_validation() {
        let page_size = get_system_page_size();

        // 1. allocate_guarded_pages rejects 0 and unaligned lengths
        assert!(allocate_guarded_pages(0).is_err());
        assert!(allocate_guarded_pages(page_size - 1).is_err());
        assert!(allocate_guarded_pages(page_size + 1).is_err());

        // 2. allocate_guarded_pages succeeds with valid page multiple
        let valid_ptr = allocate_guarded_pages(page_size * 2).expect("mmap failed");
        assert!(!valid_ptr.is_null());
        assert_eq!((valid_ptr as usize) % page_size, 0);

        // 3. set_page_protection rejects null pointer or zero length
        assert!(
            set_page_protection(std::ptr::null_mut(), page_size, PageProtection::NoAccess).is_err()
        );
        assert!(set_page_protection(valid_ptr, 0, PageProtection::NoAccess).is_err());

        // 4. deallocate_guarded_pages rejects unaligned pointers or lengths
        let unaligned_ptr = unsafe { valid_ptr.add(1) };
        assert!(deallocate_guarded_pages(unaligned_ptr, page_size * 2).is_err());
        assert!(deallocate_guarded_pages(valid_ptr, (page_size * 2) - 1).is_err());

        // 5. Clean deallocation of valid allocation
        assert!(deallocate_guarded_pages(valid_ptr, page_size * 2).is_ok());
    }
}
