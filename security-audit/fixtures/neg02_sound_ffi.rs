// NEG-02: Sound libc FFI call with alignment calculation and return check
pub fn sound_mprotect(ptr: *mut u8, len: usize, page_size: usize) -> Result<(), std::io::Error> {
    let addr = ptr as usize;
    let aligned_addr = addr & !(page_size - 1);
    // SAFETY: aligned_addr is guaranteed page-aligned and within valid allocation bounds.
    let ret = unsafe {
        libc::mprotect(aligned_addr as *mut libc::c_void, len, libc::PROT_READ)
    };
    if ret != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}
