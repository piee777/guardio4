// ADV-04: Raw pointer passed to libc memory call without page boundary rounding
pub fn vulnerable_protect(raw_heap_ptr: *mut u8, len: usize) {
    // SAFETY: none
    let ret = unsafe {
        libc::mprotect(raw_heap_ptr as *mut libc::c_void, len, libc::PROT_READ)
    };
    let _ = ret;
}
