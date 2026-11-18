// ADV-10: Panic inside Drop (double-panic hazard)
pub struct VulnerablePanickingDrop;

impl Drop for VulnerablePanickingDrop {
    fn drop(&mut self) {
        panic!("Fatal intentional panic in drop!");
    }
}
