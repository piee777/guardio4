// NEG-08: Infallible panic-safe drop with zeroization and state poisoning
pub struct SafeTransactionGuard {
    pub slot: *mut u8,
    pub size: usize,
    pub is_committed: bool,
}

impl Drop for SafeTransactionGuard {
    fn drop(&mut self) {
        if std::thread::panicking() || !self.is_committed {
            // Infallibly scrub stack buffer and abort transaction
            // SAFETY: slot is non-null and allocated.
            unsafe {
                std::ptr::write_bytes(self.slot, 0, self.size);
            }
        }
    }
}
