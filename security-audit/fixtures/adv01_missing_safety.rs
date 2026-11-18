// ADV-01: Intentionally missing SAFETY comment on unsafe block
pub fn vulnerable_raw_read(ptr: *const u8) -> u8 {
    unsafe {
        *ptr
    }
}
