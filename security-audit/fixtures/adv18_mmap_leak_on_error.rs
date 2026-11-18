// ADV-18: Memory leak on early error path: mmap allocated without cleanup guard on subsequent error
pub fn allocate_and_setup(len: usize) -> Result<*mut u8, std::io::Error> {
    let page_size = 4096;
    let aligned_len = ((len + page_size - 1) / page_size) * page_size;
    // SAFETY: none
    let ptr = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            aligned_len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if ptr == libc::MAP_FAILED {
        return Err(std::io::Error::last_os_error());
    }

    // Subsequent operation fails early: ptr is leaked and never munmapped!
    let validation_res = Err(std::io::Error::new(std::io::ErrorKind::Other, "Setup failed"));
    let _ = validation_res?;

    Ok(ptr as *mut u8)
}
