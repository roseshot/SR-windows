//! Best-effort local network change detection; no external probes.
use std::{
    collections::hash_map::DefaultHasher,
    hash::{Hash, Hasher},
    time::Duration,
};

#[cfg(windows)]
#[path = "network_windows.rs"]
mod windows;
#[cfg(unix)]
#[path = "network_unix.rs"]
mod unix;

#[cfg(unix)]
pub(crate) use unix::snapshot_excluding;
#[cfg(windows)]
pub(crate) use windows::snapshot_excluding;

fn unordered_hash(mut items: Vec<u64>) -> u64 {
    items.sort_unstable();
    let mut hash = DefaultHasher::new();
    items.hash(&mut hash);
    hash.finish()
}

// Require two consecutive matching observations before tearing down a
// generation. A transient failed read must not cause a reconnect by itself.
struct ChangeDetector {
    baseline: Option<u64>,
    candidate: Option<Option<u64>>,
}

impl ChangeDetector {
    fn observe(&mut self, current: Option<u64>) -> bool {
        if current == self.baseline {
            self.candidate = None;
            return false;
        }
        if self.candidate == Some(current) {
            return true;
        }
        self.candidate = Some(current);
        false
    }
}

pub(crate) async fn changed_excluding(previous: Option<u64>, excluded: Option<u64>) {
    let mut detector = ChangeDetector {
        baseline: previous,
        candidate: None,
    };
    loop {
        tokio::time::sleep(Duration::from_secs(5)).await;
        if detector.observe(snapshot_excluding(excluded)) {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enumeration_order_does_not_invalidate_fingerprint() {
        assert_eq!(unordered_hash(vec![3, 1, 2]), unordered_hash(vec![1, 2, 3]));
        assert_ne!(unordered_hash(vec![1, 2]), unordered_hash(vec![1, 3]));
    }

    #[test]
    fn transient_changes_do_not_restart_generation() {
        let mut detector = ChangeDetector {
            baseline: Some(1),
            candidate: None,
        };
        assert!(!detector.observe(None));
        assert!(!detector.observe(Some(1)));
        assert!(!detector.observe(Some(2)));
        assert!(!detector.observe(Some(3)));
        assert!(detector.observe(Some(3)));
    }

    #[test]
    fn sustained_offline_and_recovery_are_changes() {
        for (baseline, next) in [(Some(1), None), (None, Some(1))] {
            let mut detector = ChangeDetector {
                baseline,
                candidate: None,
            };
            assert!(!detector.observe(next));
            assert!(detector.observe(next));
        }
    }
}
