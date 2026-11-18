// ADV-02: Pointer transmutation
pub fn vulnerable_transmute(p: *const u8) -> *mut u64 {
    let raw: *mut u8 = p as *mut u8;
    // SAFETY: none
    let res = unsafe { std::mem::transmute::<*mut u8, *mut u64>(p.as_mut_ptr()) };
    res
}
