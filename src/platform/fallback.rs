use super::PlatformMemoryBackend;
use crate::error::SecurityError;

/// Fallback platform backend returning `UnsupportedPlatform` for un-implemented targets.
pub struct FallbackPlatform;

impl PlatformMemoryBackend for FallbackPlatform {
    fn allocate_guarded_pages(_size: usize) -> Result<*mut u8, SecurityError> {
        Err(SecurityError::UnsupportedPlatform(
            "Hardware MMU guard pages are not supported on this platform".into(),
        ))
    }

    fn free_guarded_pages(_ptr: *mut u8, _size: usize) -> Result<(), SecurityError> {
        Err(SecurityError::UnsupportedPlatform(
            "Memory deallocation is not supported on this platform".into(),
        ))
    }

    fn mprotect_none(_ptr: *mut u8, _size: usize) -> Result<(), SecurityError> {
        Err(SecurityError::UnsupportedPlatform(
            "Memory protection transition is not supported on this platform".into(),
        ))
    }

    fn mprotect_read_write(_ptr: *mut u8, _size: usize) -> Result<(), SecurityError> {
        Err(SecurityError::UnsupportedPlatform(
            "Memory protection transition is not supported on this platform".into(),
        ))
    }

    fn lock_memory(_ptr: *mut u8, _size: usize) -> Result<(), SecurityError> {
        Err(SecurityError::UnsupportedPlatform(
            "Physical memory pinning is not supported on this platform".into(),
        ))
    }

    fn unlock_memory(_ptr: *mut u8, _size: usize) -> Result<(), SecurityError> {
        Ok(())
    }

    fn exclude_from_core_dump(_ptr: *mut u8, _size: usize) -> Result<(), SecurityError> {
        Ok(())
    }

    fn is_debugger_attached() -> bool {
        false
    }

    fn get_page_size() -> usize {
        4096
    }

    fn harden_process() {}
}
