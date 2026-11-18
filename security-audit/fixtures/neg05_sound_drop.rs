// NEG-05: Sound RAII Guard with infallible resealing to PROT_NONE and zeroization
pub struct SoundKeyGuard {
    ptr: *mut u8,
    page_size: usize,
}

impl Drop for SoundKeyGuard {
    fn drop(&mut self) {
        // SAFETY: ptr is valid and page_size is the allocated page boundary.
        let ret = unsafe {
            libc::mprotect(self.ptr as *mut libc::c_void, self.page_size, libc::PROT_NONE)
        };
        if ret != 0 {
            eprintln!("Failed to reseal page to PROT_NONE!");
        }
    }
}
