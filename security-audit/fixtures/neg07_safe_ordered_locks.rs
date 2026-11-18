// NEG-07: Safe multi-lock acquisition ordered by pointer address to prevent ABBA deadlock
use std::sync::Mutex;

pub struct Account {
    pub balance: Mutex<f64>,
}

pub fn transfer(from: &Account, to: &Account, amount: f64) {
    let from_ptr = from as *const Account as usize;
    let to_ptr = to as *const Account as usize;

    if from_ptr == to_ptr {
        return; // Avoid self-deadlock
    }

    // Always acquire locks in strictly sorted memory address order (Global DAG)
    let (mut first_guard, mut second_guard) = if from_ptr < to_ptr {
        let g1 = from.balance.lock().unwrap();
        let g2 = to.balance.lock().unwrap();
        (g1, g2)
    } else {
        let g2 = to.balance.lock().unwrap();
        let g1 = from.balance.lock().unwrap();
        (g1, g2)
    };

    *first_guard -= amount;
    *second_guard += amount;
}
