// NEG-06: Contextually safe Ordering::Relaxed on telemetry/diagnostic metrics counter
use std::sync::atomic::{AtomicU64, Ordering};

pub struct TelemetryMetrics {
    pub diagnostic_read_counter: AtomicU64,
}

impl TelemetryMetrics {
    pub fn record_read_event(&self) {
        // Safe: non-synchronizing diagnostic counter does not gate or publish protected memory state.
        self.diagnostic_read_counter.fetch_add(1, Ordering::Relaxed);
    }
}
