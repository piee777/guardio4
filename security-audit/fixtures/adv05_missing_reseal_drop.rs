// ADV-05: RAII Guard lacking system invariant restoration
pub struct VulnerableKeyGuard {
    ptr: *mut u8,
}

impl Drop for VulnerableKeyGuard {
    fn drop(&mut self) {
        println!("Guard dropped without cleaning up memory!");
    }
}
