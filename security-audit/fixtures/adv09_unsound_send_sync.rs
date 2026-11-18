// ADV-09: Unsound manual Send / Sync implementation
pub struct VulnerableRawContainer {
    ptr: *mut u8,
}

unsafe impl Send for VulnerableRawContainer {}
unsafe impl Sync for VulnerableRawContainer {}
