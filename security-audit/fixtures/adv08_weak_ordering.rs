// ADV-08: Weak memory ordering on sensitive state flag
use std::sync::atomic::{AtomicBool, Ordering};

static PURGE_FLAG: AtomicBool = AtomicBool::new(false);

pub fn set_purge_flag() {
    PURGE_FLAG.store(true, Ordering::Relaxed);
}
