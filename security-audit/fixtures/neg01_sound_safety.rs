// NEG-01: Sound unsafe block with explicit SAFETY comment
pub fn sound_raw_read(ptr: *const u8) -> u8 {
    // SAFETY: Caller guarantees ptr is non-null, properly aligned, and points to initialized memory.
    unsafe {
        *ptr
    }
}
