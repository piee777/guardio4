// ADV-03: Unchecked libc FFI call
pub fn vulnerable_munlock(ptr: *const u8, len: usize) {
    unsafe {
        libc::munlock(ptr as *const libc::c_void, len);
    }
}
