// ADV-17: RAII guard Drop that commits state without checking std::thread::panicking()
pub struct VulnerableStateWriter {
    pub half_written_buffer: [u8; 32],
    pub state_slot: *mut [u8; 32],
}

impl Drop for VulnerableStateWriter {
    fn drop(&mut self) {
        // Vulnerable: commits half-written buffer during panic unwinding!
        // Missing if std::thread::panicking() check!
        unsafe {
            std::ptr::copy_nonoverlapping(
                self.half_written_buffer.as_ptr(),
                self.state_slot as *mut u8,
                32,
            );
        }
    }
}
