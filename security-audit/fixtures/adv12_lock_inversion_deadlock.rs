// ADV-12: Incorrect lock acquisition ordering (ABBA Deadlock hazard)
use std::sync::Mutex;

static LOCK_A: Mutex<u32> = Mutex::new(0);
static LOCK_B: Mutex<u32> = Mutex::new(0);

pub fn operation_alpha() {
    let _a = LOCK_A.lock().unwrap();
    let _b = LOCK_B.lock().unwrap();
}

pub fn operation_beta_inverted() {
    // Inverted acquisition order: acquires B before A!
    let _b = LOCK_B.lock().unwrap();
    let _a = LOCK_A.lock().unwrap();
}
