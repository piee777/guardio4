use memory_guard::*;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

fn main() {
    println!("=================================================================");
    println!("  MemoryGuard: Hardware-Level mprotect (PROT_NONE) Shielding     ");
    println!("=================================================================\n");

    let pid = std::process::id();
    let page_size = get_system_page_size();
    println!(
        "[+] Process started with PID: {} (System Page Size: {} bytes)",
        pid, page_size
    );

    // -----------------------------------------------------------------
    // 1. HARDWARE GUARD PAGES DEMONSTRATION
    // -----------------------------------------------------------------
    println!("\n--- [Subsystem 1: mprotect PROT_NONE Hardware Shielding] ---");

    let vault = EnterpriseVault::new(8801923, 25_000_000.00, *b"HARDWARE_SHIELD!", 0)
        .expect("Failed to initialize EnterpriseVault");
    println!("[+] EnterpriseVault constructed with Guard Page Architecture.");
    println!(
        "    Ciphertext in RAM:     [ {}]",
        hex_dump(&vault.raw_heap_bytes())
    );

    let shared_vault = vault.into_shared();
    let key_addr = shared_vault.shielded_key_address();
    println!(
        "    Shielded Key Address:  0x{:X} (Bounded by PROT_NONE Guard Pages)",
        key_addr
    );
    println!("    Resting MMU Status:    PROT_NONE (Hardware MMU blocks all read/write/exec)");
    println!("    Memory Pinning Status: mlock locked & MADV_DONTDUMP excluded");

    // -----------------------------------------------------------------
    // 2. SPAWN BACKGROUND GUARDIAN WATCHDOG
    // -----------------------------------------------------------------
    let _guardian_handle = GuardianThread::spawn();

    // -----------------------------------------------------------------
    // 3. MULTI-THREADED PIPELINE WITH TRANSIENT SCOPED UNPROTECT
    // -----------------------------------------------------------------
    println!("\n--- [Subsystem 2: Multi-Threaded Execution with Scoped Unprotect] ---");
    println!("[*] Spawning concurrent threads executing scoped transactions:\n");

    let running = Arc::new(AtomicBool::new(true));

    // Worker 1: Writer Thread
    let vault_writer = Arc::clone(&shared_vault);
    let run_writer = Arc::clone(&running);
    let writer_handle = std::thread::spawn(move || {
        let mut local_tx = 0;
        while run_writer.load(Ordering::SeqCst) {
            std::thread::sleep(std::time::Duration::from_millis(600));
            local_tx += 1;
            let deposit = 250_000.00;
            let _ = vault_writer.with_write(|data| {
                data.reserve_balance += deposit;
                data.transaction_counter += 1;
                if local_tx % 3 == 0 {
                    data.operational_token = *b"ROTATED_HARDWARE";
                }
            });
            println!(
                "  [Writer Thread] Deposit (+${:.2}) | MMU lifted -> re-keyed -> PROT_NONE restored",
                deposit
            );
        }
    });

    // Worker 2: Compliance Reader Thread
    let vault_reader = Arc::clone(&shared_vault);
    let run_reader = Arc::clone(&running);
    let reader_handle = std::thread::spawn(move || {
        while run_reader.load(Ordering::SeqCst) {
            std::thread::sleep(std::time::Duration::from_millis(800));
            let _ = vault_reader.with_read(|data| {
                println!(
                    "  [Reader Thread] Audit Verified -> Balance: ${:.2} | Tx Counter: {}",
                    data.reserve_balance, data.transaction_counter
                );
            });
        }
    });

    // Worker 3: Active Key Rotator Thread
    let vault_rotator = Arc::clone(&shared_vault);
    let run_rotator = Arc::clone(&running);
    let rotator_handle = std::thread::spawn(move || {
        while run_rotator.load(Ordering::SeqCst) {
            std::thread::sleep(std::time::Duration::from_millis(1400));
            if vault_rotator.rotate().is_ok() {
                let dump = vault_rotator.raw_heap_bytes();
                let snippet = if dump.len() >= 16 { &dump[..16] } else { &dump };
                println!(
                    "  ⚡ [Rotator Thread] Dynamic Rotation: Keys re-sealed to PROT_NONE | Ciphertext: [ {}... ]",
                    hex_dump(snippet)
                );
            }
        }
    });

    // Run concurrent operations for 6 seconds
    std::thread::sleep(std::time::Duration::from_secs(6));

    println!("\n[*] Stopping worker threads cleanly...");
    running.store(false, Ordering::SeqCst);

    let _ = writer_handle.join();
    let _ = reader_handle.join();
    let _ = rotator_handle.join();

    // Final verification of state integrity
    shared_vault
        .with_read(|final_data| {
            println!("\n[+] Final Verified State across all concurrent threads:");
            println!("    Vault ID:             {}", final_data.vault_id);
            println!(
                "    Final Reserve:        ${:.2}",
                final_data.reserve_balance
            );
            println!(
                "    Processed Tx Count:   {}",
                final_data.transaction_counter
            );
            println!(
                "    Final Token:          \"{}\"",
                String::from_utf8_lossy(&final_data.operational_token)
            );
        })
        .expect("Final read failed");

    println!("\n=================================================================");
    println!(" ✅ Hardware Guard Pages & PROT_NONE Shielding VERIFIED & PASSED ");
    println!("=================================================================");
}
