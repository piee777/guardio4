use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use crate::registry::purge_all_active_containers;

/// Configurable response policy for the background Guardian watchdog when a debugger is detected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WatchdogPolicy {
    /// Log the security alert to stderr without altering container state.
    LogOnly,

    /// Refuse all subsequent container access attempts by returning `SecurityError::DebuggerDetected`.
    #[default]
    RejectNewAccess,

    /// Immediately zeroize all active containers and mark them permanently poisoned.
    PurgeAndInvalidate,

    /// Zeroize all active containers and immediately terminate the process to prevent exfiltration.
    EmergencyExit,
}

static SIMULATED_DEBUGGER_ATTACHED: AtomicBool = AtomicBool::new(false);
static DEBUGGER_DETECTED_FLAG: AtomicBool = AtomicBool::new(false);

pub struct AntiDebug;

impl AntiDebug {
    /// Checks whether an interactive debugger or tracer is attached to the process.
    pub fn is_debugger_attached() -> bool {
        if SIMULATED_DEBUGGER_ATTACHED.load(Ordering::SeqCst) {
            return true;
        }

        #[cfg(target_os = "linux")]
        {
            if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
                for line in status.lines() {
                    if line.starts_with("TracerPid:") {
                        let parts: Vec<&str> = line.split_whitespace().collect();
                        if parts.len() >= 2
                            && let Ok(pid) = parts[1].parse::<u32>()
                            && pid != 0
                        {
                            return true;
                        }
                    }
                }
            }
        }

        #[cfg(windows)]
        // SAFETY: `IsDebuggerPresent` is an infallible Windows kernel query taking no pointer arguments
        // and causing no side effects.
        unsafe {
            extern "system" {
                fn IsDebuggerPresent() -> i32;
            }
            if IsDebuggerPresent() != 0 {
                return true;
            }
        }

        false
    }

    /// Simulates debugger attachment for automated security test suites.
    pub fn simulate_debugger_attach(attached: bool) {
        SIMULATED_DEBUGGER_ATTACHED.store(attached, Ordering::SeqCst);
        if attached {
            DEBUGGER_DETECTED_FLAG.store(true, Ordering::SeqCst);
        }
    }

    /// Resets simulated debugger state and cleared flags.
    pub fn reset_emergency_state() {
        SIMULATED_DEBUGGER_ATTACHED.store(false, Ordering::SeqCst);
        DEBUGGER_DETECTED_FLAG.store(false, Ordering::SeqCst);
        crate::registry::reset_emergency_purge_state();
    }

    /// Checks if a debugger has been detected or if emergency mode is active.
    #[inline(always)]
    pub fn is_emergency_active() -> bool {
        DEBUGGER_DETECTED_FLAG.load(Ordering::SeqCst)
            || crate::registry::is_emergency_purge_active()
            || Self::is_debugger_attached()
    }
}

pub struct GuardianThread;

impl GuardianThread {
    /// Spawns a background Guardian watchdog thread with the specified response policy and polling interval.
    pub fn spawn_with_policy(
        policy: WatchdogPolicy,
        poll_interval: Duration,
    ) -> std::thread::JoinHandle<()> {
        std::thread::Builder::new()
            .name("memoryguard-guardian".into())
            .spawn(move || {
                let mut heartbeat_tick: u64 = 0;

                loop {
                    std::thread::sleep(poll_interval);
                    heartbeat_tick = heartbeat_tick.wrapping_add(1);

                    if AntiDebug::is_debugger_attached() {
                        DEBUGGER_DETECTED_FLAG.store(true, Ordering::SeqCst);
                        eprintln!(
                            "\n🚨 [ALERT] Interactive debugger or tracer attached to PID {}!",
                            std::process::id()
                        );

                        match policy {
                            WatchdogPolicy::LogOnly => {
                                eprintln!("⚠️  [Guardian Policy: LogOnly] Alert logged. Execution continues.");
                            }
                            WatchdogPolicy::RejectNewAccess => {
                                eprintln!("🔒 [Guardian Policy: RejectNewAccess] Access to all protected containers refused.");
                            }
                            WatchdogPolicy::PurgeAndInvalidate => {
                                eprintln!("💥 [Guardian Policy: PurgeAndInvalidate] Zeroizing all active containers...");
                                purge_all_active_containers();
                                eprintln!("🔒 [Guardian] All active allocations wiped and poisoned.");
                            }
                            WatchdogPolicy::EmergencyExit => {
                                eprintln!("💥 [Guardian Policy: EmergencyExit] Zeroizing all active containers and terminating...");
                                purge_all_active_containers();
                                eprintln!("⛔ [Guardian] Terminating process immediately.");
                                std::process::exit(101);
                            }
                        }
                    }

                    if heartbeat_tick.is_multiple_of(6) {
                        let count = crate::registry::get_active_container_count();
                        println!(
                            "  🛡️  [Guardian Heartbeat #{} | Status: SECURE | Active Containers: {} | Policy: {:?}]",
                            heartbeat_tick / 6,
                            count,
                            policy
                        );
                    }
                }
            })
            .expect("Failed to spawn guardian thread")
    }

    /// Spawns the default Guardian watchdog (500ms interval, `RejectNewAccess` policy).
    pub fn spawn() -> std::thread::JoinHandle<()> {
        Self::spawn_with_policy(WatchdogPolicy::RejectNewAccess, Duration::from_millis(500))
    }
}
