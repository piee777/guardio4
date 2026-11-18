// ADV-14: Invalid W^X memory protection transition (PROT_READ | PROT_WRITE | PROT_EXEC)
pub fn make_page_rwx(page_ptr: *mut u8, len: usize) {
    let aligned_addr = page_ptr as usize;
    // SAFETY: none
    unsafe {
        let res = libc::mprotect(
            aligned_addr as *mut libc::c_void,
            len,
            libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC,
        );
        let _ = res;
    }
}
