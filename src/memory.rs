//! Low-overhead process diagnostics. Private bytes are not working-set bytes.

use std::mem::size_of;
use std::time::{Duration, Instant};

use windows_sys::Win32::System::{
    ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS, PROCESS_MEMORY_COUNTERS_EX},
    Threading::GetCurrentProcess,
};

const BUDGET: usize = 32_000_000;

#[derive(Clone, Copy)]
struct Sample {
    private: usize,
    working_set: usize,
    peak_working_set: usize,
}

fn query() -> Option<Sample> {
    let mut counters = PROCESS_MEMORY_COUNTERS_EX {
        cb: size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32,
        ..Default::default()
    };
    // SAFETY: the current-process pseudo-handle needs no close. The EX
    // structure starts with PROCESS_MEMORY_COUNTERS; cb supplies its full size.
    let ok = unsafe {
        K32GetProcessMemoryInfo(
            GetCurrentProcess(),
            (&mut counters as *mut PROCESS_MEMORY_COUNTERS_EX).cast::<PROCESS_MEMORY_COUNTERS>(),
            counters.cb,
        )
    };
    (ok != 0).then_some(Sample {
        private: counters.PrivateUsage,
        working_set: counters.WorkingSetSize,
        peak_working_set: counters.PeakWorkingSetSize,
    })
}

#[cfg(test)]
pub(crate) fn test_private_bytes() -> usize {
    query().expect("Windows process memory counters").private
}

#[derive(Default)]
pub struct Memory {
    current: Option<Sample>,
    sampled_peak_private: usize,
    last_sample: Option<Instant>,
}

impl Memory {
    pub fn sample(&mut self) {
        let now = Instant::now();
        if self
            .last_sample
            .is_some_and(|last| now.duration_since(last) < Duration::from_secs(1))
        {
            return;
        }
        self.last_sample = Some(now);
        self.current = query();
        if let Some(sample) = self.current {
            self.sampled_peak_private = self.sampled_peak_private.max(sample.private);
        }
    }

    pub fn summary(&self) -> String {
        let Some(sample) = self.current else {
            return "Process memory unavailable".into();
        };
        let mb = |bytes: usize| bytes as f64 / 1_000_000.0;
        let status = if sample.private > BUDGET {
            "over budget"
        } else {
            "within budget"
        };
        format!(
            "Private {:.1}/32 MB ({status}) | sampled peak {:.1} MB | working set {:.1} MB (peak {:.1})",
            mb(sample.private),
            mb(self.sampled_peak_private),
            mb(sample.working_set),
            mb(sample.peak_working_set),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn process_memory_can_be_sampled() {
        let mut memory = Memory::default();
        memory.sample();
        let sample = memory.current.expect("Windows process memory counters");
        assert!(sample.private > 0);
        assert!(sample.working_set > 0);
        assert!(sample.peak_working_set >= sample.working_set);
        assert_eq!(memory.sampled_peak_private, sample.private);
        let last = memory.last_sample;
        memory.sample();
        assert_eq!(memory.last_sample, last);
    }
}
