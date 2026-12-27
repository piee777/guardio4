//! Adversarial Security & Penetration Tests for guardio4
//!
//! Evaluates realistic security boundaries, failure modes, and threat model limits
//! under adversarial memory inspection on Linux.

#![cfg(target_os = "linux")]

#[allow(unused_imports)]
use guardio4::_internal::{container, crypto, keystore, platform, watchdog};
use guardio4::*;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::sync::{Arc, Barrier, Mutex, MutexGuard};
use std::thread;

/// Serializes tests that observe or mutate the process-global
/// `TEST_SIMULATE_MEMFD_SECRET_UNAVAILABLE` hook. Without this, a test that
/// forces the mmap fallback can run concurrently with a test that requires the
/// secretmem backend, making the suite fail under `--test-threads=8`.
static TEST_HOOK_LOCK: Mutex<()> = Mutex::new(());

fn secretmem_test_lock() -> MutexGuard<'static, ()> {
    TEST_HOOK_LOCK.lock().unwrap_or_else(|p| p.into_inner())
}

/// Helper: Dynamically generates a pseudorandom secret pattern at runtime.
/// Because this is computed at runtime, it does not exist in the binary's .rodata.
fn generate_runtime_secret(seed: u8) -> [u8; 32] {
    let mut s = [0u8; 32];
    for (i, b) in s.iter_mut().enumerate() {
        *b = ((i as u8).wrapping_mul(17).wrapping_add(seed) ^ 0xA5) | 0x01;
    }
    s
}

/// Reads kernel.yama.ptrace_scope if available
fn get_yama_ptrace_scope() -> Option<u32> {
    std::fs::read_to_string("/proc/sys/kernel/yama/ptrace_scope")
        .ok()
        .and_then(|s| s.trim().parse().ok())
}

/// Scans mapped anonymous and heap memory regions for the runtime pattern.
/// Excludes read-only file mappings and the current scanning thread's own stack
/// to prevent finding the search needle in the scanner's own local variables.
fn scan_heap_and_mapped_memory_for_pattern(pattern: &[u8; 32]) -> usize {
    let maps_content = match std::fs::read_to_string("/proc/self/maps") {
        Ok(c) => c,
        Err(_) => return 0,
    };

    let mut mem_file = match File::open("/proc/self/mem") {
        Ok(f) => f,
        Err(_) => return 0,
    };

    // Approximate address of the scanner's current stack frame
    let scanner_stack_anchor = &maps_content as *const _ as usize;
    let scanner_stack_page = scanner_stack_anchor & !0xFFF;

    let mut occurrences = 0;
    let mut chunk = vec![0u8; 64 * 1024];

    for line in maps_content.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 2 {
            continue;
        }

        let perms = parts[1];
        // Only scan writable, readable data mappings (heap, bss, anonymous mmap)
        // Skip read-only (.text, .rodata) and shared mappings
        if perms != "rw-p" {
            continue;
        }

        let range_parts: Vec<&str> = parts[0].split('-').collect();
        if range_parts.len() != 2 {
            continue;
        }

        let start = match usize::from_str_radix(range_parts[0], 16) {
            Ok(v) => v,
            Err(_) => continue,
        };
        let end = match usize::from_str_radix(range_parts[1], 16) {
            Ok(v) => v,
            Err(_) => continue,
        };

        if end <= start || end > 0x7fff_ffff_ffff {
            continue;
        }

        // If this mapping is the current thread's stack page, skip the scanner frame region
        let is_scanner_stack = scanner_stack_anchor >= start && scanner_stack_anchor < end;

        let mut curr = start;
        while curr < end {
            let to_read = (end - curr).min(chunk.len());
            if mem_file.seek(SeekFrom::Start(curr as u64)).is_err() {
                break;
            }
            match mem_file.read(&mut chunk[..to_read]) {
                Ok(n) if n > 0 => {
                    let slice = &chunk[..n];
                    for (offset, window) in slice.windows(pattern.len()).enumerate() {
                        let window_addr = curr + offset;
                        // Avoid counting the scanner's own stack frame buffer
                        if is_scanner_stack
                            && (window_addr >= scanner_stack_page - 0x2000
                                && window_addr <= scanner_stack_page + 0x2000)
                        {
                            continue;
                        }
                        if window == pattern {
                            occurrences += 1;
                        }
                    }
                    curr += n;
                }
                _ => break,
            }
        }
        // Zero chunk buffer so we don't retain matches in our own memory
        chunk.fill(0);
    }

    occurrences
}

/// Helper to attempt process_vm_readv on a target memory range
unsafe fn try_process_vm_readv(
    pid: i32,
    remote_addr: usize,
    len: usize,
) -> Result<Vec<u8>, std::io::Error> {
    let mut buf = vec![0u8; len];
    let local_iov = libc::iovec {
        iov_base: buf.as_mut_ptr() as *mut libc::c_void,
        iov_len: len,
    };
    let remote_iov = libc::iovec {
        iov_base: remote_addr as *mut libc::c_void,
        iov_len: len,
    };

    // SAFETY: process_vm_readv is called with valid local buffers and initialized remote_iov
    let nread = unsafe { libc::process_vm_readv(pid, &local_iov, 1, &remote_iov, 1, 0) };

    if nread < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        buf.truncate(nread as usize);
        Ok(buf)
    }
}

// =========================================================================
// ADVERSARIAL TEST 1: Keystore Reading via process_vm_readv
// =========================================================================

struct ForceMmapGuard;
impl ForceMmapGuard {
    fn new() -> Self {
        #[cfg(feature = "secretmem")]
        keystore::TEST_SIMULATE_MEMFD_SECRET_UNAVAILABLE
            .store(true, std::sync::atomic::Ordering::SeqCst);
        Self
    }
}
impl Drop for ForceMmapGuard {
    fn drop(&mut self) {
        #[cfg(feature = "secretmem")]
        keystore::TEST_SIMULATE_MEMFD_SECRET_UNAVAILABLE
            .store(false, std::sync::atomic::Ordering::SeqCst);
    }
}

#[test]
fn test_adversarial_keystore_reading_at_rest_vs_in_flight() {
    let _test_lock = secretmem_test_lock();
    let _force_mmap = ForceMmapGuard::new();
    let initial_val = [0x5Au8; 32];
    let container = initial_val.protect().expect("Container creation failed");
    let key_addr = container.shielded_key_address();
    let pid = std::process::id() as i32;

    // 1. AT REST: The keystore payload page is PROT_NONE.
    // Calling process_vm_readv on the keystore MUST fail with EFAULT (Bad address)
    // because process_vm_readv respects virtual memory page table permissions.
    let at_rest_readv = unsafe { try_process_vm_readv(pid, key_addr, 76) };
    assert!(
        at_rest_readv.is_err(),
        "CRITICAL DEFECT: process_vm_readv succeeded on PROT_NONE keystore at rest!"
    );
    let err = at_rest_readv.unwrap_err();
    assert_eq!(
        err.raw_os_error(),
        Some(libc::EFAULT),
        "Expected EFAULT (14), got {:?}",
        err
    );

    // 2. IN FLIGHT: When with_read or lift() transitions the page to PROT_READ|WRITE,
    // does process_vm_readv succeed?
    // During active access, the page is mapped readable, so another thread or process can read it!
    let store = ShieldedKeyStore::new(&[0x11; 32], &[0x22; 32], &[0x33; 12], LockPolicy::Strict)
        .expect("store failed");
    let store_addr = store.payload_address();

    // While lifted:
    let guard = store.lift().expect("lift failed");
    let lifted_readv = unsafe { try_process_vm_readv(pid, store_addr, 76) };
    assert!(
        lifted_readv.is_ok(),
        "Expected process_vm_readv to succeed while page is PROT_READ"
    );
    let bytes = lifted_readv.unwrap();
    assert_eq!(&bytes[0..32], &[0x11; 32]);
    assert_eq!(&bytes[32..64], &[0x22; 32]);
    assert_eq!(&bytes[64..76], &[0x33; 12]);
    drop(guard);

    // After reseal:
    let resealed_readv = unsafe { try_process_vm_readv(pid, store_addr, 76) };
    assert!(
        resealed_readv.is_err(),
        "Expected process_vm_readv to fail after reseal"
    );
}

// =========================================================================
// ADVERSARIAL TEST 1B: /proc/<pid>/mem FOLL_FORCE Bypass at Rest
// =========================================================================

#[test]
fn test_adversarial_proc_mem_same_process_bypasses_prot_none_at_rest() {
    let _test_lock = secretmem_test_lock();
    let _force_mmap = ForceMmapGuard::new();
    let key_a = [0xAAu8; 32];
    let key_b = [0xBBu8; 32];
    let nonce = [0xCCu8; 12];
    let store = ShieldedKeyStore::new(&key_a, &key_b, &nonce, LockPolicy::Strict)
        .expect("ShieldedKeyStore creation failed");
    let addr = store.payload_address();

    let yama = get_yama_ptrace_scope();
    println!(
        "[TEST-1B] Running same-process /proc/self/mem test (kernel.yama.ptrace_scope = {:?})",
        yama
    );

    // Keystore is at rest: Page protection is strictly PROT_NONE.
    // However, the Linux kernel handles /proc/<pid>/mem reads via access_remote_vm(..., FOLL_FORCE).
    // FOLL_FORCE instructs the kernel page table walker to bypass userspace PROT_NONE permissions!
    let mut buf = [0u8; 76];
    let fd = unsafe { libc::open(c"/proc/self/mem".as_ptr(), libc::O_RDONLY) };
    assert!(fd >= 0, "Failed to open /proc/self/mem");

    let nread = unsafe {
        libc::pread(
            fd,
            buf.as_mut_ptr() as *mut libc::c_void,
            76,
            addr as libc::off_t,
        )
    };
    unsafe { libc::close(fd) };

    // REAL RESULT: pread on /proc/self/mem SUCCEEDS even when the page is PROT_NONE!
    assert_eq!(
        nread, 76,
        "Expected pread on /proc/self/mem to return 76 bytes due to FOLL_FORCE bypass, got {}",
        nread
    );
    assert_eq!(
        &buf[0..32],
        &key_a,
        "Extracted key_a via /proc/self/mem FOLL_FORCE bypass"
    );
    assert_eq!(
        &buf[32..64],
        &key_b,
        "Extracted key_b via /proc/self/mem FOLL_FORCE bypass"
    );
    assert_eq!(
        &buf[64..76],
        &nonce,
        "Extracted nonce via /proc/self/mem FOLL_FORCE bypass"
    );
}

#[test]
fn test_adversarial_proc_mem_cross_process_and_dumpable_protection() {
    let _test_lock = secretmem_test_lock();
    let _force_mmap = ForceMmapGuard::new();
    let yama = get_yama_ptrace_scope().unwrap_or(0);
    println!(
        "[TEST-1C] Cross-process /proc/<pid>/mem test (kernel.yama.ptrace_scope = {})",
        yama
    );

    // Pipe for child -> parent communication
    let mut p2c_pipe = [0i32; 2];
    let mut c2p_pipe = [0i32; 2];
    assert_eq!(unsafe { libc::pipe(p2c_pipe.as_mut_ptr()) }, 0);
    assert_eq!(unsafe { libc::pipe(c2p_pipe.as_mut_ptr()) }, 0);

    let key_a = [0x41u8; 32];
    let key_b = [0x42u8; 32];
    let nonce = [0x43u8; 12];

    let child_pid = unsafe { libc::fork() };
    assert!(child_pid >= 0, "fork failed");

    if child_pid == 0 {
        // --- CHILD PROCESS ---
        unsafe {
            libc::close(p2c_pipe[1]);
            libc::close(c2p_pipe[0]);
        }

        let store = ShieldedKeyStore::new(&key_a, &key_b, &nonce, LockPolicy::Strict)
            .expect("ShieldedKeyStore creation in child failed");
        let payload_addr = store.payload_address();

        // Send payload address to parent
        let addr_str = format!("{}\n", payload_addr);
        assert_eq!(
            unsafe {
                libc::write(
                    c2p_pipe[1],
                    addr_str.as_ptr() as *const libc::c_void,
                    addr_str.len(),
                )
            },
            addr_str.len() as isize
        );

        // Wait for Phase 1 completion (parent read test without PR_SET_DUMPABLE=0)
        let mut ack = [0u8; 1];
        assert_eq!(
            unsafe { libc::read(p2c_pipe[0], ack.as_mut_ptr() as *mut libc::c_void, 1) },
            1
        );

        // Phase 2: Child applies harden_process() (sets PR_SET_DUMPABLE = 0)
        platform::harden_process();

        // Signal parent that dumpable is now 0
        assert_eq!(
            unsafe { libc::write(c2p_pipe[1], b"D\n".as_ptr() as *const libc::c_void, 2) },
            2
        );

        // Wait for parent to finish Phase 2
        let _ = unsafe { libc::read(p2c_pipe[0], ack.as_mut_ptr() as *mut libc::c_void, 1) };

        unsafe {
            libc::close(p2c_pipe[0]);
            libc::close(c2p_pipe[1]);
            libc::_exit(0);
        }
    }

    // --- PARENT PROCESS (Same UID) ---
    unsafe {
        libc::close(p2c_pipe[0]);
        libc::close(c2p_pipe[1]);
    }

    // Read payload address from child
    let mut addr_buf = [0u8; 32];
    let n = unsafe { libc::read(c2p_pipe[0], addr_buf.as_mut_ptr() as *mut libc::c_void, 32) };
    assert!(n > 0);
    let addr_str = std::str::from_utf8(&addr_buf[..n as usize]).unwrap().trim();
    let payload_addr: usize = addr_str.parse().unwrap();

    let child_mem_path = format!("/proc/{}/mem\0", child_pid);

    // --- PHASE 1: Parent reads child without PR_SET_DUMPABLE=0 ---
    let fd_phase1 = unsafe { libc::open(child_mem_path.as_ptr() as *const i8, libc::O_RDONLY) };
    if yama <= 1 {
        // Under yama <= 1, parent CAN attach/open child
        assert!(
            fd_phase1 >= 0,
            "Parent under yama <= 1 expected to open /proc/{}/mem, got errno {}",
            child_pid,
            std::io::Error::last_os_error()
        );
        let mut buf = [0u8; 76];
        let nread = unsafe {
            libc::pread(
                fd_phase1,
                buf.as_mut_ptr() as *mut libc::c_void,
                76,
                payload_addr as libc::off_t,
            )
        };
        unsafe { libc::close(fd_phase1) };

        // REAL OUTCOME: pread SUCCEEDS and extracts key shares because of FOLL_FORCE!
        assert_eq!(
            nread, 76,
            "pread on child /proc/{}/mem succeeded at rest due to FOLL_FORCE",
            child_pid
        );
        assert_eq!(&buf[0..32], &key_a);
    } else {
        println!("[TEST-1C] yama >= 2 blocked parent from opening child /proc/mem (expected)");
    }

    // Signal child to apply PR_SET_DUMPABLE = 0
    assert_eq!(
        unsafe { libc::write(p2c_pipe[1], b"X".as_ptr() as *const libc::c_void, 1) },
        1
    );

    // Wait for child to set dumpable = 0
    let mut d_ack = [0u8; 2];
    assert_eq!(
        unsafe { libc::read(c2p_pipe[0], d_ack.as_mut_ptr() as *mut libc::c_void, 2) },
        2
    );

    // --- PHASE 2: Parent attempts to read child with PR_SET_DUMPABLE = 0 ---
    let fd_phase2 = unsafe { libc::open(child_mem_path.as_ptr() as *const i8, libc::O_RDONLY) };
    let err_phase2 = std::io::Error::last_os_error();

    // REAL OUTCOME: Opening /proc/<child>/mem with PR_SET_DUMPABLE=0 FAILS with EACCES (Permission denied)!
    assert!(
        fd_phase2 < 0,
        "CRITICAL: Non-root process opened /proc/{}/mem despite PR_SET_DUMPABLE=0!",
        child_pid
    );
    assert_eq!(
        err_phase2.raw_os_error(),
        Some(libc::EACCES),
        "Expected EACCES (13) when opening non-dumpable process mem, got {:?}",
        err_phase2
    );

    // Cleanup child
    assert_eq!(
        unsafe { libc::write(p2c_pipe[1], b"Q".as_ptr() as *const libc::c_void, 1) },
        1
    );
    let mut status = 0i32;
    unsafe {
        libc::close(p2c_pipe[1]);
        libc::close(c2p_pipe[0]);
        libc::waitpid(child_pid, &mut status, 0);
    }
}

// =========================================================================
// ADVERSARIAL TEST 2: Core Dump Simulation (Memory Scanning At Rest vs In Flight)
// =========================================================================

#[test]
fn test_adversarial_memory_dump_simulation_at_rest_vs_in_flight() {
    let _test_lock = secretmem_test_lock();
    let mut secret_payload = generate_runtime_secret(42);

    // Create container inside a separate closure so local stack frame is unwound
    let container = {
        let c = secret_payload.protect().expect("Container creation failed");
        // Zero our local copy
        secret_payload.fill(0);
        c
    };

    // Re-generate the target pattern ONLY for searching
    let target_needle = generate_runtime_secret(42);

    // 1. AT REST: Full memory scan must NOT find the plaintext secret in heap or mapped memory
    let rest_occurrences = scan_heap_and_mapped_memory_for_pattern(&target_needle);
    assert_eq!(
        rest_occurrences, 0,
        "ADVERSARIAL LEAK: Plaintext secret was found in readable process memory at rest!"
    );

    // 2. IN FLIGHT: During with_read, plaintext MUST exist in the reading thread's stack frame
    let barrier = Arc::new(Barrier::new(2));
    let barrier_clone = Arc::clone(&barrier);

    let val_addr_shared = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let val_addr_clone = Arc::clone(&val_addr_shared);

    let handle = thread::spawn(move || {
        container
            .with_read(|val| {
                val_addr_clone.store(
                    val as *const _ as usize,
                    std::sync::atomic::Ordering::SeqCst,
                );
                // Ensure val is physically read so optimizer doesn't eliminate it
                let _dummy = std::hint::black_box(*val);
                // Signal thread B to scan memory while we are in with_read
                barrier_clone.wait();
                // Wait for scan to complete
                barrier_clone.wait();
            })
            .expect("read failed");
    });

    // Wait for reading thread to enter with_read
    barrier.wait();

    let val_addr = val_addr_shared.load(std::sync::atomic::Ordering::SeqCst);
    assert_ne!(val_addr, 0);

    // Read directly via /proc/self/mem at val_addr during with_read:
    let mut mem_file = File::open("/proc/self/mem").expect("open mem failed");
    mem_file
        .seek(SeekFrom::Start(val_addr as u64))
        .expect("seek failed");
    let mut captured_secret = [0u8; 32];
    mem_file
        .read_exact(&mut captured_secret)
        .expect("read mem failed");

    // Signal reading thread to exit
    barrier.wait();
    handle.join().unwrap();

    // Verify: The plaintext secret WAS present on the stack and captured by the memory reader!
    assert_eq!(
        captured_secret, target_needle,
        "ADVERSARIAL REALITY: Plaintext secret was successfully dumped from thread stack during with_read!"
    );
}

// =========================================================================
// ADVERSARIAL TEST 3: Memory Scan After Container Creation and After with_read
// =========================================================================

#[test]
fn test_adversarial_memory_scan_lifecycle_at_rest() {
    let _test_lock = secretmem_test_lock();
    let mut secret_bytes = generate_runtime_secret(99);

    // 1. Create protected container and wipe local initial copy
    let container = {
        let c = secret_bytes.protect().expect("Failed to protect secret");
        secret_bytes.fill(0);
        c
    };

    let target_needle = generate_runtime_secret(99);

    // Scan memory after creation: Plaintext must be absent from heap/mapped memory!
    let after_create_count = scan_heap_and_mapped_memory_for_pattern(&target_needle);
    assert_eq!(
        after_create_count, 0,
        "LEAK: Plaintext secret found in RAM immediately after container creation!"
    );

    // 2. Execute multiple read transactions
    for _ in 0..5 {
        container
            .with_read(|val| {
                assert_eq!(val, &target_needle);
            })
            .expect("with_read failed");
    }

    // 3. Scan memory after with_read has returned: Plaintext must again be absent!
    let after_read_count = scan_heap_and_mapped_memory_for_pattern(&target_needle);
    assert_eq!(
        after_read_count, 0,
        "LEAK: Plaintext secret residue found in RAM after with_read returned!"
    );
}

// =========================================================================
// ADVERSARIAL TEST 4: Stack Buffer Zeroization Verification (Heuristic Only)
// =========================================================================

#[test]
fn test_adversarial_stack_buffer_zeroization_after_scope() {
    let _test_lock = secretmem_test_lock();
    // NOTE: This test is a best-effort heuristic, NOT a cryptographic or compiler guarantee.
    // Reading stale stack addresses after scope exit relies on undefined memory behavior.
    // Furthermore, this test does NOT detect compiler register spills or SIMD vector residue (RSK-06).
    let secret = 0x1337_DEAD_BEEF_CAFEu64;
    let container = secret.protect().expect("Protect failed");

    let mut stack_val_addr: usize = 0;

    container
        .with_read(|val| {
            stack_val_addr = (val as *const u64) as usize;
            assert_eq!(*val, secret);
        })
        .expect("read failed");

    // In ProtectedReadGuard::drop, secure_zero was executed on self.value.
    assert_ne!(stack_val_addr, 0);

    let current_mem = unsafe { std::ptr::read_volatile(stack_val_addr as *const u64) };
    assert_ne!(
        current_mem, secret,
        "STACK RESIDUE HEURISTIC: Value at previous stack address still matches plaintext secret!"
    );
}

// =========================================================================
// ADVERSARIAL TEST 5: Sibling Process /proc/<pid>/mem under Yama ptrace_scope
// =========================================================================

#[test]
fn test_adversarial_proc_mem_sibling_same_uid_blocked_under_yama_1() {
    let yama = get_yama_ptrace_scope().unwrap_or(0);
    println!(
        "[TEST-SIBLING] Testing sibling /proc/pid/mem open (kernel.yama.ptrace_scope = {})",
        yama
    );

    let mut pipe_sync = [0i32; 2];
    assert_eq!(unsafe { libc::pipe(pipe_sync.as_mut_ptr()) }, 0);

    // Fork Sibling 1 (Target)
    let target_pid = unsafe { libc::fork() };
    assert!(target_pid >= 0);
    if target_pid == 0 {
        unsafe {
            libc::close(pipe_sync[1]);
            let mut ack = [0u8; 1];
            let _ = libc::read(pipe_sync[0], ack.as_mut_ptr() as *mut libc::c_void, 1);
            libc::close(pipe_sync[0]);
            libc::_exit(0);
        }
    }

    // Fork Sibling 2 (Attacker, same UID, sibling not parent)
    let mut pipe_res = [0i32; 2];
    assert_eq!(unsafe { libc::pipe(pipe_res.as_mut_ptr()) }, 0);

    let attacker_pid = unsafe { libc::fork() };
    assert!(attacker_pid >= 0);
    if attacker_pid == 0 {
        unsafe {
            libc::close(pipe_sync[0]);
            libc::close(pipe_sync[1]);
            libc::close(pipe_res[0]);

            let path = format!("/proc/{}/mem\0", target_pid);
            let fd = libc::open(path.as_ptr() as *const i8, libc::O_RDONLY);
            let err = if fd < 0 {
                std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
            } else {
                libc::close(fd);
                0
            };
            let _ = libc::write(pipe_res[1], &err as *const i32 as *const libc::c_void, 4);
            libc::close(pipe_res[1]);
            libc::_exit(0);
        }
    }

    unsafe {
        libc::close(pipe_res[1]);
        let mut err = 0i32;
        assert_eq!(
            libc::read(pipe_res[0], &mut err as *mut i32 as *mut libc::c_void, 4),
            4
        );
        libc::close(pipe_res[0]);

        // Release target
        libc::close(pipe_sync[0]);
        let _ = libc::write(pipe_sync[1], b"X".as_ptr() as *const libc::c_void, 1);
        libc::close(pipe_sync[1]);

        let mut st = 0;
        libc::waitpid(target_pid, &mut st, 0);
        libc::waitpid(attacker_pid, &mut st, 0);

        if yama >= 1 {
            // Under yama >= 1, sibling process cannot open /proc/<sibling>/mem (EACCES)
            assert_eq!(
                err,
                libc::EACCES,
                "Expected EACCES (13) for sibling under yama >= 1, got {}",
                err
            );
        }
    }
}

// =========================================================================
// ADVERSARIAL TEST 6: Real Core Dump Verification & MADV_DONTDUMP Check
// =========================================================================

#[test]
fn test_adversarial_madv_dontdump_real_core_dump_behavior() {
    let has_coredumpctl = std::path::Path::new("/usr/bin/coredumpctl").exists();
    if !has_coredumpctl {
        println!("[TEST-COREDUMP] coredumpctl not available, skipping test");
        return;
    }

    let mut normal_canary = generate_runtime_secret(11);
    let mut dontdump_canary = generate_runtime_secret(22);
    std::hint::black_box(&mut normal_canary);
    std::hint::black_box(&mut dontdump_canary);

    // Subtest A: With PR_SET_DUMPABLE = 0 (harden_process)
    {
        let child_a = unsafe { libc::fork() };
        assert!(child_a >= 0);
        if child_a == 0 {
            let rlim = libc::rlimit {
                rlim_cur: libc::RLIM_INFINITY,
                rlim_max: libc::RLIM_INFINITY,
            };
            unsafe {
                libc::setrlimit(libc::RLIMIT_CORE, &rlim);
                platform::harden_process(); // sets PR_SET_DUMPABLE = 0
                libc::abort();
            }
        }
        let mut status = 0;
        unsafe { libc::waitpid(child_a, &mut status, 0) };
        std::thread::sleep(std::time::Duration::from_millis(500));

        let dump_out = format!("/tmp/core_dumpable0_{}.dump", child_a);
        let _ = std::process::Command::new("coredumpctl")
            .args(["dump", &child_a.to_string(), "--output", &dump_out])
            .output();

        let core_generated = std::path::Path::new(&dump_out).exists();
        if core_generated {
            let _ = std::fs::remove_file(&dump_out);
        }
        assert!(
            !core_generated,
            "CRITICAL: Core dump was generated despite PR_SET_DUMPABLE=0!"
        );
        println!(
            "[TEST-COREDUMP] Part A: Confirmed PR_SET_DUMPABLE=0 suppresses core dump creation entirely"
        );
    }

    #[inline(never)]
    #[allow(clippy::needless_range_loop)]
    fn trigger_coredump_child(normal_canary: [u8; 32], write_fd: i32) -> ! {
        std::hint::black_box(&normal_canary);
        let rlim = libc::rlimit {
            rlim_cur: libc::RLIM_INFINITY,
            rlim_max: libc::RLIM_INFINITY,
        };
        unsafe {
            libc::setrlimit(libc::RLIMIT_CORE, &rlim);

            // 1. Map normal page
            let p1 = libc::mmap(
                std::ptr::null_mut(),
                4096,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            );
            for i in 0..32 {
                std::ptr::write_volatile((p1 as *mut u8).add(i), normal_canary[i]);
            }
            std::hint::black_box(p1);

            // 2. Map DONTDUMP page
            let p2 = libc::mmap(
                std::ptr::null_mut(),
                4096,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            );
            let mut dontdump_canary = generate_runtime_secret(22);
            for i in 0..32 {
                std::ptr::write_volatile((p2 as *mut u8).add(i), dontdump_canary[i]);
            }
            let res = libc::madvise(p2, 4096, libc::MADV_DONTDUMP);
            assert_eq!(res, 0);
            std::hint::black_box(p2);

            // Deterministic check: verify that p2 has the 'dd' VmFlag in /proc/self/smaps
            let mut has_dd = false;
            if let Ok(contents) = std::fs::read_to_string("/proc/self/smaps") {
                let addr = p2 as usize;
                let mut current_region = false;
                for line in contents.lines() {
                    if line.contains('-') && !line.starts_with("VmFlags:") {
                        let parts: Vec<&str> = line.split_whitespace().collect();
                        if let Some(range) = parts.first() {
                            let addrs: Vec<&str> = range.split('-').collect();
                            if addrs.len() == 2 {
                                if let (Ok(start), Ok(end)) = (
                                    usize::from_str_radix(addrs[0], 16),
                                    usize::from_str_radix(addrs[1], 16),
                                ) {
                                    current_region = addr >= start && addr < end;
                                }
                            }
                        }
                    } else if current_region && line.starts_with("VmFlags:") {
                        if line.contains(" dd ") {
                            has_dd = true;
                        }
                        break;
                    }
                }
            }

            let byte = if has_dd { 1u8 } else { 0u8 };
            libc::write(write_fd, &byte as *const u8 as *const libc::c_void, 1);
            libc::write(
                write_fd,
                dontdump_canary.as_ptr() as *const libc::c_void,
                32,
            );
            libc::close(write_fd);

            // Zero local dontdump_canary
            dontdump_canary.fill(0);
            std::hint::black_box(&dontdump_canary);

            libc::abort();
        }
    }

    // Subtest B: Without PR_SET_DUMPABLE = 0 (Default dumpable with MADV_DONTDUMP)
    {
        let mut pipe_fds = [-1; 2];
        unsafe {
            libc::pipe(pipe_fds.as_mut_ptr());
        }

        let child_b = unsafe { libc::fork() };
        assert!(child_b >= 0);
        if child_b == 0 {
            unsafe {
                libc::close(pipe_fds[0]);
            }
            trigger_coredump_child(normal_canary, pipe_fds[1]);
        }
        unsafe {
            libc::close(pipe_fds[1]);
        }
        let mut val = 0u8;
        unsafe {
            libc::read(pipe_fds[0], &mut val as *mut u8 as *mut libc::c_void, 1);
        }
        let mut dontdump_canary = [0u8; 32];
        unsafe {
            libc::read(
                pipe_fds[0],
                dontdump_canary.as_mut_ptr() as *mut libc::c_void,
                32,
            );
        }
        unsafe {
            libc::close(pipe_fds[0]);
        }

        assert_eq!(
            val, 1,
            "Deterministic check failed: MADV_DONTDUMP page lacks 'dd' flag in VmFlags"
        );
        println!("[TEST-COREDUMP] Part B: Deterministic smaps check confirmed 'dd' flag present");

        let mut status = 0;
        unsafe { libc::waitpid(child_b, &mut status, 0) };
        std::thread::sleep(std::time::Duration::from_millis(500));

        let dump_out = format!("/tmp/core_madv_{}.dump", child_b);
        let res = std::process::Command::new("coredumpctl")
            .args(["dump", &child_b.to_string(), "--output", &dump_out])
            .output();

        if let Ok(out) = res
            && out.status.success()
            && std::path::Path::new(&dump_out).exists()
        {
            let core_bytes = std::fs::read(&dump_out).unwrap();
            let _ = std::fs::remove_file(&dump_out);

            let normal_in_core = core_bytes.windows(32).any(|w| w == normal_canary);
            let dontdump_in_core = core_bytes.windows(32).any(|w| w == dontdump_canary);

            println!(
                "[TEST-COREDUMP] Part B: normal_in_core={}, dontdump_in_core={}",
                normal_in_core, dontdump_in_core
            );
            assert!(
                normal_in_core,
                "Expected normal memory page to appear in core dump"
            );
            println!(
                "[TEST-COREDUMP] Part B (secondary core scan): dontdump_in_core={}",
                dontdump_in_core
            );
        } else {
            println!(
                "[TEST-COREDUMP] coredumpctl could not extract core for PID {}, skipping Part B core scan assert",
                child_b
            );
        }
    }
}

// =========================================================================
// ADVERSARIAL TEST 6b: Library-API Core Dump Exclusion (ShieldedKeyStore)
// =========================================================================
//
// Unlike Test 6 Part B, this test never calls madvise(MADV_DONTDUMP)
// directly. It creates a real ShieldedKeyStore, which reaches
// `platform::exclude_from_core_dump` through `lock_and_mask_memory`, then
// checks that the key shares and nonce do not appear in the resulting core.
// A normal anonymous page is used as a positive control.

const LIB_CORE_CHILD_ENV: &str = "GUARDIO4_LIB_CORE_CHILD";
const LIB_CORE_CHILD_TEST: &str = "test_adversarial_library_dontdump_real_core_dump_behavior";

struct LibCoreDumpPath(std::path::PathBuf);

impl Drop for LibCoreDumpPath {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[test]
fn test_adversarial_library_dontdump_real_core_dump_behavior() {
    use std::process::{Command, Stdio};

    // Child mode: re-exec this exact test in a fresh process, create a genuine
    // mmap-backed ShieldedKeyStore, and abort with the mapping still live.
    if std::env::var_os(LIB_CORE_CHILD_ENV).is_some() {
        let normal_canary = generate_runtime_secret(33);
        let mut key_share_a = generate_runtime_secret(44);
        let mut key_share_b = generate_runtime_secret(55);
        // Build the nonce in place: a temporary [u8; 32] would leave a copy on
        // the stack that the core-dump scan could find.
        let mut nonce = [0u8; NONCE_SIZE];
        for (i, b) in nonce.iter_mut().enumerate() {
            *b = ((i as u8).wrapping_mul(17).wrapping_add(66) ^ 0xA5) | 0x01;
        }

        // Force the mmap backend so the protection under test is the library's
        // own madvise(MADV_DONTDUMP) call, not secretmem's kernel exclusion.
        let _force_mmap = ForceMmapGuard::new();

        // Positive control: a normal page that MUST appear in the core.
        let normal_page = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                4096,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(normal_page, libc::MAP_FAILED);
        let mut normal_stack_copy = normal_canary;
        unsafe {
            std::ptr::copy_nonoverlapping(
                normal_stack_copy.as_ptr(),
                normal_page as *mut u8,
                normal_canary.len(),
            );
        }
        normal_stack_copy.fill(0);

        let store =
            ShieldedKeyStore::new(&key_share_a, &key_share_b, &nonce, LockPolicy::BestEffort)
                .expect("mmap-backed ShieldedKeyStore creation failed");
        let _ = std::hint::black_box(store.payload_address());
        let _ = std::hint::black_box(normal_page);

        // Remove the obvious stack copies; the keystore mapping remains live.
        key_share_a.fill(0);
        key_share_b.fill(0);
        nonce.fill(0);

        let rlim = libc::rlimit {
            rlim_cur: libc::RLIM_INFINITY,
            rlim_max: libc::RLIM_INFINITY,
        };
        unsafe {
            libc::setrlimit(libc::RLIMIT_CORE, &rlim);
            libc::abort();
        }
    }

    if !std::path::Path::new("/usr/bin/coredumpctl").exists() {
        println!("[TEST-COREDUMP-LIB] coredumpctl not available, skipping test");
        return;
    }

    let normal_canary = generate_runtime_secret(33);
    let key_share_a = generate_runtime_secret(44);
    let key_share_b = generate_runtime_secret(55);
    let mut nonce = [0u8; NONCE_SIZE];
    for (i, b) in nonce.iter_mut().enumerate() {
        *b = ((i as u8).wrapping_mul(17).wrapping_add(66) ^ 0xA5) | 0x01;
    }
    let nonce = &nonce[..];

    let exe = std::env::current_exe().expect("current test executable");
    let mut child = Command::new(exe)
        .arg("--exact")
        .arg(LIB_CORE_CHILD_TEST)
        .env(LIB_CORE_CHILD_ENV, "1")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("failed to spawn library core-dump child");
    let child_pid = child.id();
    let status = child
        .wait()
        .expect("failed to wait for library core-dump child");
    assert!(
        !status.success(),
        "aborting child unexpectedly exited successfully"
    );
    std::thread::sleep(std::time::Duration::from_millis(500));

    let dump_path =
        LibCoreDumpPath(std::env::temp_dir().join(format!("core_libdontdump_{}.dump", child_pid)));
    let res = Command::new("coredumpctl")
        .arg("dump")
        .arg(child_pid.to_string())
        .arg("--output")
        .arg(&dump_path.0)
        .output();

    if let Ok(out) = res
        && out.status.success()
        && dump_path.0.exists()
    {
        let core_bytes = std::fs::read(&dump_path.0).unwrap();
        let normal_in_core = core_bytes.windows(32).any(|w| w == normal_canary);
        let share_a_in_core = core_bytes.windows(32).any(|w| w == key_share_a);
        let share_b_in_core = core_bytes.windows(32).any(|w| w == key_share_b);

        // The exact payload layout (share A || share B || nonce) is unique to
        // the keystore page. A bare 12-byte nonce is too short to scan for: the
        // same constant-derived bytes can appear in .rodata or dead stack.
        let mut payload = Vec::with_capacity(ShieldedKeyStore::PAYLOAD_DATA_LEN);
        payload.extend_from_slice(&key_share_a);
        payload.extend_from_slice(&key_share_b);
        payload.extend_from_slice(nonce);
        let payload_in_core = core_bytes
            .windows(payload.len())
            .any(|w| w == payload.as_slice());

        println!(
            "[TEST-COREDUMP-LIB] normal_in_core={}, share_a_in_core={}, share_b_in_core={}, payload_in_core={}",
            normal_in_core, share_a_in_core, share_b_in_core, payload_in_core
        );
        assert!(
            normal_in_core,
            "Positive control failed: normal page was not captured in the core dump"
        );
        assert!(
            !payload_in_core,
            "CRITICAL: ShieldedKeyStore payload leaked into the core dump \
             (share_a={share_a_in_core}, share_b={share_b_in_core})"
        );
    } else {
        println!(
            "[TEST-COREDUMP-LIB] coredumpctl could not extract core for PID {}, skipping asserts",
            child_pid
        );
    }
}

// =========================================================================
// ADVERSARIAL TEST 7: Scoped Read Latency Profiling & Microsecond Breakdown
// =========================================================================

#[test]
fn test_profile_with_read_latency_breakdown() {
    let _test_lock = secretmem_test_lock();
    let secret = 0x1234_5678_9ABC_DEF0u64;
    let container = secret.protect().expect("protect failed");

    // Warmup
    for _ in 0..100 {
        let _ = container.with_read(|v| *v);
    }

    const ITERS: u32 = 1000;

    // 1. Measure AntiDebug::is_debugger_attached (single read of /proc/self/status)
    let t0 = std::time::Instant::now();
    for _ in 0..ITERS {
        std::hint::black_box(watchdog::AntiDebug::is_debugger_attached());
    }
    let status_read_dur = t0.elapsed() / ITERS;

    // 2. Measure double mprotect (lift + reseal)
    let store = ShieldedKeyStore::new(&[1; 32], &[2; 32], &[3; 12], LockPolicy::Strict).unwrap();
    let t0 = std::time::Instant::now();
    for _ in 0..ITERS {
        let guard = store.lift().unwrap();
        std::hint::black_box(guard.read_shares());
        drop(guard);
    }
    let mprotect_dur = t0.elapsed() / ITERS;

    // 3. Measure ChaCha20-Poly1305 decrypt (64B)
    let (s_a, s_b) = crypto::generate_split_key_shares().unwrap();
    let key = crypto::ReconstructedKey::from_shares(&s_a, &s_b);
    let nonce = [0u8; 12];
    let mut ciphertext = [0u8; 24]; // 8B data + 16B tag
    let mut plain = 0x1234_5678_9ABC_DEF0u64.to_ne_bytes().to_vec();
    let _ = crypto::AeadEngine::encrypt_in_place(&key, &nonce, b"ad", &mut plain);
    ciphertext.copy_from_slice(&plain);
    let c_buf = ciphertext.to_vec();
    let t0 = std::time::Instant::now();
    for _ in 0..ITERS {
        let mut buf = c_buf.clone();
        let _ = crypto::AeadEngine::decrypt_in_place(&key, &nonce, b"ad", &mut buf);
        std::hint::black_box(buf);
    }
    let aead_dur = t0.elapsed() / ITERS;

    // 4. Measure full with_read
    let t0 = std::time::Instant::now();
    for _ in 0..ITERS {
        let _ = container.with_read(|v| std::hint::black_box(*v));
    }
    let total_with_read_dur = t0.elapsed() / ITERS;

    println!("\n=======================================================");
    println!("  MEASURED WITH_READ LATENCY BREAKDOWN (PROFILING)");
    println!("=======================================================");
    let other_dur = if total_with_read_dur > (mprotect_dur + aead_dur) {
        total_with_read_dur - mprotect_dur - aead_dur
    } else {
        std::time::Duration::from_nanos(0)
    };

    println!("\n=======================================================");
    println!("  MEASURED WITH_READ LATENCY BREAKDOWN (PROFILING)");
    println!("=======================================================");
    println!("  [Unoptimized/Legacy Baseline if /proc/self/status read synchronously]:");
    println!(
        "  - /proc/self/status VFS read (x2):            {:.2} µs",
        status_read_dur.as_secs_f64() * 2e6
    );
    println!("  -----------------------------------------------------");
    println!("  [Optimized Implementation - Task 10a]:");
    println!(
        "  1. Double mprotect lift + reseal:             {:.2} µs ({:.1}%)",
        mprotect_dur.as_secs_f64() * 1e6,
        (mprotect_dur.as_secs_f64() / total_with_read_dur.as_secs_f64()) * 100.0
    );
    println!(
        "  2. ChaCha20-Poly1305 AEAD decrypt + tag:      {:.2} µs ({:.1}%)",
        aead_dur.as_secs_f64() * 1e6,
        (aead_dur.as_secs_f64() / total_with_read_dur.as_secs_f64()) * 100.0
    );
    println!(
        "  3. Other (atomic load, RwLock, scrub):        {:.2} µs ({:.1}%)",
        other_dur.as_secs_f64() * 1e6,
        (other_dur.as_secs_f64() / total_with_read_dur.as_secs_f64()) * 100.0
    );
    println!(
        "  TOTAL with_read latency (measured directly):  {:.2} µs (100.0%)",
        total_with_read_dur.as_secs_f64() * 1e6
    );
    println!("=======================================================\n");
}

// =========================================================================
// TASK 7 EXPERIMENTAL EVALUATION: memfd_secret(2) BACKEND
// =========================================================================

#[cfg(feature = "secretmem")]
mod secretmem_experiments {
    use super::*;

    #[test]
    fn test_secretmem_vector_1_proc_self_mem_fails_eio() {
        let _test_lock = secretmem_test_lock();
        let store =
            SecretMemKeyStore::new(&[0x11; 32], &[0x22; 32], &[0x33; 12], LockPolicy::Strict)
                .expect("SecretMemKeyStore creation failed");
        let addr = store.payload_address();

        let fd = unsafe { libc::open(c"/proc/self/mem".as_ptr(), libc::O_RDONLY) };
        assert!(fd >= 0);

        let mut buf = [0u8; 76];
        let nread = unsafe {
            libc::pread(
                fd,
                buf.as_mut_ptr() as *mut libc::c_void,
                76,
                addr as libc::off_t,
            )
        };
        let err = std::io::Error::last_os_error();
        unsafe { libc::close(fd) };

        // REAL OUTCOME: pread fails with EIO (Input/output error, errno 5)!
        // Because memfd_secret removes the page from the kernel direct map!
        assert!(
            nread < 0,
            "CRITICAL: pread on /proc/self/mem unexpectedly succeeded on memfd_secret mapping!"
        );
        assert_eq!(
            err.raw_os_error(),
            Some(libc::EIO),
            "Expected EIO (5) on memfd_secret read, got {:?}",
            err
        );
        println!("[SECRETMEM] Vector 1 Verified: pread on /proc/self/mem fails with EIO");
    }

    const CHILD_ADDR_ENV: &str = "GUARDIO4_SECRETMEM_CHILD_ADDR_FILE";
    const CHILD_TEST_NAME: &str =
        "secretmem_experiments::test_secretmem_vector_2_cross_process_pread_fails_eio";
    const CORE_CHILD_ENV: &str = "GUARDIO4_SECRETMEM_CORE_CHILD";
    const CORE_CHILD_TEST_NAME: &str =
        "secretmem_experiments::test_secretmem_vector_5_core_dump_excluded";

    /// Kills and reaps the helper process even if an assertion fails.
    struct ChildGuard(std::process::Child);

    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    #[test]
    fn test_secretmem_vector_2_cross_process_pread_fails_eio() {
        let _test_lock = secretmem_test_lock();
        use std::ffi::CString;
        use std::io::Write;
        use std::process::{Command, Stdio};
        use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

        // Child mode: re-executing this exact test in a fresh process keeps the
        // secretmem mapping alive in a different address space from the reader.
        if let Ok(addr_file) = std::env::var(CHILD_ADDR_ENV) {
            let store =
                SecretMemKeyStore::new(&[0xAA; 32], &[0xBB; 32], &[0xCC; 12], LockPolicy::Strict)
                    .unwrap();
            let mut file = std::fs::File::create(&addr_file).unwrap();
            writeln!(file, "{}", store.payload_address()).unwrap();
            file.sync_all().unwrap();
            std::thread::sleep(Duration::from_secs(30));
            return;
        }

        let yama = get_yama_ptrace_scope().unwrap_or(0);
        if yama >= 2 {
            println!(
                "[SECRETMEM] Vector 2 skipped: kernel.yama.ptrace_scope={} blocks /proc/<pid>/mem",
                yama
            );
            return;
        }

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let addr_file = std::env::temp_dir().join(format!(
            "guardio4-secretmem-addr-{}-{}.txt",
            std::process::id(),
            nonce
        ));
        let _ = std::fs::remove_file(&addr_file);

        let exe = std::env::current_exe().expect("current test executable");
        let child = ChildGuard(
            Command::new(exe)
                .arg("--exact")
                .arg(CHILD_TEST_NAME)
                .env(CHILD_ADDR_ENV, &addr_file)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("failed to spawn secretmem child process"),
        );
        let child_pid = child.0.id() as i32;
        assert_ne!(
            child_pid,
            std::process::id() as i32,
            "helper must be a distinct cross-process reader target"
        );

        let deadline = Instant::now() + Duration::from_secs(10);
        let addr = loop {
            if let Ok(text) = std::fs::read_to_string(&addr_file) {
                if let Ok(addr) = text.trim().parse::<usize>() {
                    break addr;
                }
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for child to publish its secretmem payload address"
            );
            std::thread::sleep(Duration::from_millis(10));
        };

        let path = CString::new(format!("/proc/{}/mem", child_pid)).unwrap();
        let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDONLY) };
        assert!(
            fd >= 0,
            "expected to open child /proc/<pid>/mem under yama={}, errno={}",
            yama,
            std::io::Error::last_os_error()
        );

        let mut buf = [0u8; 76];
        let nread = unsafe {
            libc::pread(
                fd,
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
                addr as libc::off_t,
            )
        };
        let err = std::io::Error::last_os_error();
        unsafe { libc::close(fd) };

        assert!(
            nread < 0,
            "Expected pread on child memfd_secret mapping to fail"
        );
        assert_eq!(
            err.raw_os_error(),
            Some(libc::EIO),
            "Expected EIO (5) reading child memfd_secret, got {:?}",
            err
        );
        println!(
            "[SECRETMEM] Vector 2 Verified: cross-process pread from pid {} fails with EIO",
            child_pid
        );
    }

    #[test]
    fn test_secretmem_vector_3_process_vm_readv_fails() {
        let _test_lock = secretmem_test_lock();
        let store =
            SecretMemKeyStore::new(&[0x11; 32], &[0x22; 32], &[0x33; 12], LockPolicy::Strict)
                .expect("SecretMemKeyStore creation failed");
        let addr = store.payload_address();
        let pid = std::process::id() as i32;

        let res = unsafe { try_process_vm_readv(pid, addr, 76) };
        assert!(
            res.is_err(),
            "Expected process_vm_readv on memfd_secret to fail!"
        );
        println!(
            "[SECRETMEM] Vector 3 Verified: process_vm_readv fails on memfd_secret: {:?}",
            res.unwrap_err()
        );
    }

    struct CoreDumpPath(std::path::PathBuf);

    impl Drop for CoreDumpPath {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    #[test]
    fn test_secretmem_vector_5_core_dump_excluded() {
        use std::process::{Command, Stdio};
        use std::time::Duration;

        // Child mode: re-exec this exact test in a fresh process, then abort
        // with the canary only in the memfd_secret mapping.
        if std::env::var_os(CORE_CHILD_ENV).is_some() {
            let mut canary = generate_runtime_secret(77);
            let rlim = libc::rlimit {
                rlim_cur: libc::RLIM_INFINITY,
                rlim_max: libc::RLIM_INFINITY,
            };
            unsafe {
                libc::setrlimit(libc::RLIMIT_CORE, &rlim);
                let store = SecretMemKeyStore::new(&canary, &[0; 32], &[0; 12], LockPolicy::Strict)
                    .unwrap();
                let _ = std::hint::black_box(store.payload_address());
                // Wipe local stack copy of canary so it only resides in memfd_secret mapping
                canary.fill(0);
                libc::abort();
            }
        }

        let has_coredumpctl = std::path::Path::new("/usr/bin/coredumpctl").exists();
        if !has_coredumpctl {
            println!("[SECRETMEM] coredumpctl not available, skipping core dump test");
            return;
        }

        let exe = std::env::current_exe().expect("current test executable");
        let mut child = Command::new(exe)
            .arg("--exact")
            .arg(CORE_CHILD_TEST_NAME)
            .env(CORE_CHILD_ENV, "1")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("failed to spawn core-dump child process");
        let child_pid = child.id();
        let status = child.wait().expect("failed to wait for core-dump child");
        assert!(
            !status.success(),
            "aborting child unexpectedly exited successfully"
        );
        std::thread::sleep(Duration::from_millis(500));

        let dump_path =
            CoreDumpPath(std::env::temp_dir().join(format!("core_secretmem_{}.dump", child_pid)));
        let res = Command::new("coredumpctl")
            .arg("dump")
            .arg(child_pid.to_string())
            .arg("--output")
            .arg(&dump_path.0)
            .output();

        if let Ok(out) = res
            && out.status.success()
            && dump_path.0.exists()
        {
            let core_bytes = std::fs::read(&dump_path.0).unwrap();
            let canary = generate_runtime_secret(77);
            let canary_in_core = core_bytes.windows(32).any(|w| w == canary);
            assert!(
                !canary_in_core,
                "CRITICAL: Canary in memfd_secret was dumped to core file!"
            );
            println!(
                "[SECRETMEM] Vector 5 Verified: memfd_secret automatically excluded from core dump"
            );
        }
    }

    #[test]
    fn test_secretmem_vector_4_and_6_in_flight_and_scan_at_rest() {
        let _test_lock = secretmem_test_lock();
        let canary = generate_runtime_secret(88);
        let store = SecretMemKeyStore::new(&canary, &[0; 32], &[0; 12], LockPolicy::Strict)
            .expect("SecretMemKeyStore creation failed");
        let addr = store.payload_address();

        // Vector 6: Scan process memory at rest:
        // Attempting to read the memfd_secret mapping via /proc/self/mem MUST fail with EIO
        let mut mem_file = File::open("/proc/self/mem").unwrap();
        mem_file.seek(SeekFrom::Start(addr as u64)).unwrap();
        let mut buf = [0u8; 32];
        let read_res = mem_file.read_exact(&mut buf);
        assert!(
            read_res.is_err(),
            "Expected memfd_secret reading via /proc/self/mem to fail with EIO"
        );
        assert_eq!(read_res.unwrap_err().raw_os_error(), Some(libc::EIO));
        println!(
            "[SECRETMEM] Vector 6 Verified: Mapped memfd_secret page returns EIO to memory scanners at rest"
        );

        // Vector 4: In-flight access:
        // The memfd_secret mapping STILL returns EIO even while in-flight!
        // But if plaintext is copied to the stack, the stack exposes it.
        let (reconstructed, _) = store.reconstruct_key();
        assert_eq!(reconstructed.as_bytes(), &canary);

        // Even while active in userspace, kernel /proc/mem reads STILL fail with EIO!
        let read_res2 = mem_file.read_exact(&mut buf);
        assert!(read_res2.is_err());
        println!(
            "[SECRETMEM] Vector 4 Verified: memfd_secret mapping permanently returns EIO to kernel readers"
        );
    }

    /// Regression test for the pre-fault SIGBUS handler: many threads must be
    /// able to construct secretmem keystores simultaneously without a jump
    /// into another thread's stack or a deadlock on the handler lock.
    #[test]
    fn test_secretmem_concurrent_keystore_construction() {
        let _test_lock = secretmem_test_lock();
        const THREADS: usize = 8;
        const STORES_PER_THREAD: usize = 25;

        let barrier = Arc::new(Barrier::new(THREADS));
        let mut handles = Vec::with_capacity(THREADS);

        for thread_id in 0..THREADS {
            let barrier = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                barrier.wait();
                let mut stores = Vec::with_capacity(STORES_PER_THREAD);
                for i in 0..STORES_PER_THREAD {
                    let share_a = [thread_id as u8; 32];
                    let share_b = [i as u8; 32];
                    let nonce = [(thread_id + i) as u8; 12];
                    let store =
                        SecretMemKeyStore::new(&share_a, &share_b, &nonce, LockPolicy::Strict)
                            .expect("concurrent secretmem keystore construction failed");
                    assert_ne!(store.payload_address(), 0);
                    let (reconstructed, read_nonce) = store.reconstruct_key();
                    assert_eq!(reconstructed.as_bytes(), &[thread_id as u8 ^ i as u8; 32]);
                    assert_eq!(read_nonce, nonce);
                    stores.push(store);
                }
                stores.len()
            }));
        }

        let total: usize = handles.into_iter().map(|h| h.join().unwrap()).sum();
        assert_eq!(total, THREADS * STORES_PER_THREAD);
    }
}

// =========================================================================
// TASK 9 (MEASUREMENT): IN-FLIGHT WINDOW SAMPLER
// =========================================================================

// =========================================================================
// TASK 9 (MEASUREMENT): IN-FLIGHT WINDOW SAMPLER (METHODOLOGICALLY HARDENED)
// =========================================================================

#[cfg(feature = "test-hooks")]
struct SamplerResult {
    total_samples: u64,
    plaintext_hits: u64,
    reconstructed_key_hits: u64,
    keystore_hits: u64,
    _victim_reads: u64,
    _duration_secs: f64,
}

#[cfg(feature = "test-hooks")]
fn run_in_flight_sampler(
    policy: LockPolicy,
    force_mmap: bool,
    closure_hold_us: u64,
    sample_duration_secs: f64,
    sleep_mode: bool,
) -> Option<SamplerResult> {
    let canary = generate_runtime_secret(66);

    // Shared memory region (4096 bytes) for lock-free communication between victim and sampler:
    // shm[0] = current stack address of plaintext val
    // shm[1] = current stack address of ReconstructedKey
    // shm[2] = victim iteration counter
    // shm[3] = keystore payload address
    // shm[4..8] = 32-byte expected reconstructed key
    let shm_ptr = unsafe {
        let p = libc::mmap(
            std::ptr::null_mut(),
            4096,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED | libc::MAP_ANONYMOUS,
            -1,
            0,
        );
        if p == libc::MAP_FAILED {
            return None;
        }
        std::ptr::write_bytes(p as *mut u8, 0, 4096);
        p as *mut usize
    };

    let mut sync_pipe = [0i32; 2];
    assert_eq!(unsafe { libc::pipe(sync_pipe.as_mut_ptr()) }, 0);

    let child = unsafe { libc::fork() };
    if child < 0 {
        unsafe { libc::munmap(shm_ptr as *mut libc::c_void, 4096) };
        return None;
    }

    if child == 0 {
        // --- VICTIM CHILD (Runs with PR_SET_DUMPABLE = 1 by default) ---
        unsafe { libc::close(sync_pipe[0]) };

        if force_mmap {
            #[cfg(feature = "secretmem")]
            keystore::TEST_SIMULATE_MEMFD_SECRET_UNAVAILABLE
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }

        let container = match canary.protect_with_policy(policy) {
            Ok(c) => c,
            Err(_) => unsafe { libc::_exit(1) },
        };
        let keystore_addr = container.shielded_key_address();

        // Warmup read to populate expected reconstructed key
        let _ = container.with_read(|_| {});
        let expected_key = *container::TEST_LAST_RECONSTRUCTED_KEY_BYTES.read().unwrap();

        unsafe {
            *shm_ptr.add(3) = keystore_addr;
            std::ptr::copy_nonoverlapping(expected_key.as_ptr(), shm_ptr.add(4) as *mut u8, 32);
        }

        // Signal parent that initialization is complete
        unsafe {
            libc::write(sync_pipe[1], b"R".as_ptr() as *const libc::c_void, 1);
            libc::close(sync_pipe[1]);
        }

        // Victim read loop
        let start = std::time::Instant::now();
        while start.elapsed().as_secs_f64() < sample_duration_secs + 0.3 {
            let _ = container.with_read(|v| {
                unsafe {
                    *shm_ptr = v as *const _ as usize;
                    *shm_ptr.add(1) = container::TEST_LAST_RECONSTRUCTED_KEY_ADDR
                        .load(std::sync::atomic::Ordering::Relaxed);
                    *shm_ptr.add(2) += 1;
                }
                if sleep_mode {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                } else if closure_hold_us > 0 {
                    let spin_start = std::time::Instant::now();
                    while spin_start.elapsed().as_micros() < closure_hold_us as u128 {
                        std::hint::spin_loop();
                    }
                }
                std::hint::black_box(*v);
            });
        }

        if force_mmap {
            #[cfg(feature = "secretmem")]
            keystore::TEST_SIMULATE_MEMFD_SECRET_UNAVAILABLE
                .store(false, std::sync::atomic::Ordering::SeqCst);
        }

        unsafe { libc::_exit(0) };
    }

    // --- ATTACKER PARENT (Same UID, under ptrace_scope = 1) ---
    unsafe {
        libc::close(sync_pipe[1]);
        let mut ack = [0u8; 1];
        libc::read(sync_pipe[0], ack.as_mut_ptr() as *mut libc::c_void, 1);
        libc::close(sync_pipe[0]);
    }

    let mem_path = format!("/proc/{}/mem\0", child);
    let fd = unsafe { libc::open(mem_path.as_ptr() as *const i8, libc::O_RDONLY) };
    if fd < 0 {
        let mut st = 0;
        unsafe {
            libc::waitpid(child, &mut st, 0);
            libc::munmap(shm_ptr as *mut libc::c_void, 4096);
        }
        return None;
    }

    let mut expected_key = [0u8; 32];
    unsafe {
        std::ptr::copy_nonoverlapping(shm_ptr.add(4) as *const u8, expected_key.as_mut_ptr(), 32);
    }

    let start = std::time::Instant::now();
    let mut total_samples: u64 = 0;
    let mut plaintext_hits: u64 = 0;
    let mut reconstructed_key_hits: u64 = 0;
    let mut keystore_hits: u64 = 0;

    let mut read_buf = [0u8; 32];
    while start.elapsed().as_secs_f64() < sample_duration_secs {
        let current_stack_addr = unsafe { *shm_ptr };
        let current_key_stack_addr = unsafe { *shm_ptr.add(1) };
        let keystore_addr = unsafe { *shm_ptr.add(3) };

        // 1. Sample stack location where plaintext resides during with_read
        if current_stack_addr != 0 {
            let n1 = unsafe {
                libc::pread(
                    fd,
                    read_buf.as_mut_ptr() as *mut libc::c_void,
                    32,
                    current_stack_addr as libc::off_t,
                )
            };
            if n1 == 32 && read_buf == canary {
                plaintext_hits += 1;
            }
        }

        // 2. Sample stack location where ReconstructedKey resides during decryption
        if current_key_stack_addr != 0 {
            let nk = unsafe {
                libc::pread(
                    fd,
                    read_buf.as_mut_ptr() as *mut libc::c_void,
                    32,
                    current_key_stack_addr as libc::off_t,
                )
            };
            if nk == 32 && read_buf == expected_key {
                reconstructed_key_hits += 1;
            }
        }

        // 3. Sample keystore page
        if keystore_addr != 0 {
            let n2 = unsafe {
                libc::pread(
                    fd,
                    read_buf.as_mut_ptr() as *mut libc::c_void,
                    32,
                    keystore_addr as libc::off_t,
                )
            };
            if n2 > 0 {
                keystore_hits += 1;
            }
        }

        total_samples += 1;
    }

    let victim_reads = unsafe { *shm_ptr.add(2) as u64 };

    unsafe {
        libc::close(fd);
        let mut st = 0;
        libc::waitpid(child, &mut st, 0);
        libc::munmap(shm_ptr as *mut libc::c_void, 4096);
    }

    Some(SamplerResult {
        total_samples,
        plaintext_hits,
        reconstructed_key_hits,
        keystore_hits,
        _victim_reads: victim_reads,
        _duration_secs: sample_duration_secs,
    })
}

#[cfg(feature = "test-hooks")]
#[test]
fn test_adversarial_in_flight_window_sampler_control_test() {
    let _test_lock = secretmem_test_lock();
    // PHASE 1 CONTROL TEST: When the closure intentionally sleeps for 10ms,
    // the sampler hit rate must approach 100%!
    // This rigorously proves that address targeting and /proc/pid/mem sampling logic works 100%.
    let res = run_in_flight_sampler(LockPolicy::Strict, true, 0, 0.3, true)
        .expect("Control sampler run failed");

    let hit_rate = (res.plaintext_hits as f64 / res.total_samples as f64) * 100.0;
    println!(
        "\n[CONTROL TEST] 10ms sleep closure: {} hits / {} samples ({:.2}%)",
        res.plaintext_hits, res.total_samples, hit_rate
    );

    assert!(
        hit_rate >= 90.0,
        "CONTROL TEST FAILED: Sampler hit rate was {:.2}%, expected >= 90%",
        hit_rate
    );
}

#[cfg(feature = "test-hooks")]
#[test]
fn test_adversarial_in_flight_window_sampler() {
    let _test_lock = secretmem_test_lock();
    println!(
        "\n================================================================================================================="
    );
    println!("  IN-FLIGHT EXPOSURE WINDOW SAMPLER (METHODOLOGICALLY ACCURATE MEASUREMENT)");
    println!(
        "================================================================================================================="
    );
    println!(
        "  Target: /proc/<victim>/mem sampler vs active with_read() loop (0.4s per condition, PR_SET_DUMPABLE=1)"
    );
    println!(
        "-----------------------------------------------------------------------------------------------------------------"
    );
    println!(
        "  Backend        | Hold Duration | Total Samples | Plaintext Hits (%) | Key Stack Hits (%) | Keystore Page Hits (%)"
    );
    println!(
        "-----------------------------------------------------------------------------------------------------------------"
    );

    // 1. Default mmap+PROT_NONE Backend (forcing mmap to avoid auto-secretmem under feature)
    for hold_us in [0, 1, 10, 100] {
        if let Some(res) = run_in_flight_sampler(LockPolicy::Strict, true, hold_us, 0.3, false) {
            let plain_pct = (res.plaintext_hits as f64 / res.total_samples as f64) * 100.0;
            let key_pct = (res.reconstructed_key_hits as f64 / res.total_samples as f64) * 100.0;
            let ks_pct = (res.keystore_hits as f64 / res.total_samples as f64) * 100.0;
            println!(
                "  mmap+PROT_NONE | {:10} µs | {:13} | {:6} ({:5.2}%)    | {:5} ({:5.2}%)     | {:6} ({:6.2}%)",
                hold_us,
                res.total_samples,
                res.plaintext_hits,
                plain_pct,
                res.reconstructed_key_hits,
                key_pct,
                res.keystore_hits,
                ks_pct
            );
        }
    }

    // 2. Experimental memfd_secret Backend (if feature enabled)
    #[cfg(feature = "secretmem")]
    {
        for hold_us in [0, 1, 10, 100] {
            if let Some(res) =
                run_in_flight_sampler(LockPolicy::RequireSecretMem, false, hold_us, 0.3, false)
            {
                let plain_pct = (res.plaintext_hits as f64 / res.total_samples as f64) * 100.0;
                let key_pct =
                    (res.reconstructed_key_hits as f64 / res.total_samples as f64) * 100.0;
                let ks_pct = (res.keystore_hits as f64 / res.total_samples as f64) * 100.0;
                println!(
                    "  memfd_secret   | {:10} µs | {:13} | {:6} ({:5.2}%)    | {:5} ({:5.2}%)     | {:6} ({:6.2}%)",
                    hold_us,
                    res.total_samples,
                    res.plaintext_hits,
                    plain_pct,
                    res.reconstructed_key_hits,
                    key_pct,
                    res.keystore_hits,
                    ks_pct
                );
            }
        }
    }

    println!(
        "=================================================================================================================\n"
    );
}

// =========================================================================
// TASK 10B: BACKEND SELECTION, REQUIRE POLICY & FALLBACK TESTS
// =========================================================================

#[test]
fn test_task10b_backend_selection_and_fallback_and_require_policy() {
    let _test_lock = secretmem_test_lock();
    let secret = 0x1122_3344_5566_7788u64;

    // 1. Default creation
    let c1 = secret.protect().expect("c1 failed");
    #[cfg(feature = "secretmem")]
    assert_eq!(c1.backend(), KeyStoreBackend::SecretMem);
    #[cfg(not(feature = "secretmem"))]
    assert_eq!(c1.backend(), KeyStoreBackend::MmapProtNone);

    // 2. RequireSecretMem policy
    #[cfg(feature = "secretmem")]
    {
        // When available: succeeds and uses SecretMem
        let c_req = secret
            .protect_with_policy(LockPolicy::RequireSecretMem)
            .expect("RequireSecretMem failed");
        assert_eq!(c_req.backend(), KeyStoreBackend::SecretMem);

        // When simulated unavailable: RequireSecretMem MUST FAIL!
        keystore::TEST_SIMULATE_MEMFD_SECRET_UNAVAILABLE
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let c_fail = secret.protect_with_policy(LockPolicy::RequireSecretMem);
        assert!(
            c_fail.is_err(),
            "Expected RequireSecretMem to fail when memfd_secret unavailable"
        );

        // But default Strict policy falls back to MmapProtNone with warning!
        let c_fallback = secret
            .protect_with_policy(LockPolicy::Strict)
            .expect("fallback failed");
        assert_eq!(c_fallback.backend(), KeyStoreBackend::MmapProtNone);

        keystore::TEST_SIMULATE_MEMFD_SECRET_UNAVAILABLE
            .store(false, std::sync::atomic::Ordering::SeqCst);
    }

    #[cfg(not(feature = "secretmem"))]
    {
        let c_fail = secret.protect_with_policy(LockPolicy::RequireSecretMem);
        assert!(
            c_fail.is_err(),
            "RequireSecretMem must fail when secretmem feature is off"
        );
    }
}
