// ADV-13: Unchecked libc::mprotect in helper routine
pub fn toggle_protection_unchecked(ptr: *mut u8, len: usize) {
    // SAFETY: none
    unsafe {
        libc::mprotect(ptr as *mut libc::c_void, len, libc::PROT_READ | libc::PROT_WRITE);
    }
}
