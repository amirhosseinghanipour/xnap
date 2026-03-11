use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use tracing::info;

use crate::CaptureStats;

pub struct AtomicCaptureStats {
    pub packets_received: AtomicU64,
    pub packets_dropped: AtomicU64,
    pub packets_if_dropped: AtomicU64,
    pub bytes_received: AtomicU64,
}

impl AtomicCaptureStats {
    pub fn new() -> Self {
        Self {
            packets_received: AtomicU64::new(0),
            packets_dropped: AtomicU64::new(0),
            packets_if_dropped: AtomicU64::new(0),
            bytes_received: AtomicU64::new(0),
        }
    }

    pub fn inc_received(&self, bytes: u64) {
        self.packets_received.fetch_add(1, Ordering::Relaxed);
        self.bytes_received.fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn inc_dropped(&self) {
        self.packets_dropped.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_if_dropped(&self) {
        self.packets_if_dropped.fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> CaptureStats {
        CaptureStats {
            packets_received: self.packets_received.load(Ordering::Relaxed),
            packets_dropped: self.packets_dropped.load(Ordering::Relaxed),
            packets_if_dropped: self.packets_if_dropped.load(Ordering::Relaxed),
            bytes_received: self.bytes_received.load(Ordering::Relaxed),
        }
    }
}

impl Default for AtomicCaptureStats {
    fn default() -> Self {
        Self::new()
    }
}

pub struct StatsReporter {
    stats: Arc<AtomicCaptureStats>,
    interval: Duration,
}

impl StatsReporter {
    pub fn new(stats: Arc<AtomicCaptureStats>, interval: Duration) -> Self {
        Self { stats, interval }
    }

    pub fn run(&self, running: Arc<AtomicBool>) {
        while running.load(Ordering::Relaxed) {
            std::thread::sleep(self.interval);
            if !running.load(Ordering::Relaxed) {
                break;
            }
            let snap = self.stats.snapshot();
            info!(
                packets_received = snap.packets_received,
                packets_dropped = snap.packets_dropped,
                packets_if_dropped = snap.packets_if_dropped,
                bytes_received = snap.bytes_received,
                "capture stats"
            );
        }
    }
}
