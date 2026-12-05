//! Sample upstream cumulative proxy transport counters without additional sockets.

use std::sync::Arc;
use std::time::Instant;

use shadowsocks_service::net::FlowStat;

#[derive(Default)]
pub struct Traffic {
    source: Option<Arc<FlowStat>>,
    previous: Option<(Instant, u64, u64)>,
    pub tx: u64,
    pub rx: u64,
    pub tx_rate: f64,
    pub rx_rate: f64,
}

impl Traffic {
    pub fn attach(&mut self, source: Arc<FlowStat>) {
        *self = Self {
            source: Some(source),
            ..Self::default()
        };
        self.sample();
    }

    pub fn detach(&mut self) {
        if let Some(source) = self.source.take() {
            self.tx = source.tx();
            self.rx = source.rx();
        }
        self.previous = None;
        self.tx_rate = 0.0;
        self.rx_rate = 0.0;
    }

    pub fn sample(&mut self) {
        let Some(source) = &self.source else {
            return;
        };
        let now = Instant::now();
        let (tx, rx) = (source.tx(), source.rx());
        if let Some((at, old_tx, old_rx)) = self.previous {
            let elapsed = now.duration_since(at).as_secs_f64();
            if elapsed < 0.5 {
                return;
            }
            self.tx_rate = rate(tx, old_tx, elapsed);
            self.rx_rate = rate(rx, old_rx, elapsed);
        }
        self.tx = tx;
        self.rx = rx;
        self.previous = Some((now, tx, rx));
    }

    pub fn summary(&self) -> String {
        format!(
            "Upload {}/s · Download {}/s | Sent {} · Received {}",
            units(self.tx_rate),
            units(self.rx_rate),
            units(self.tx as f64),
            units(self.rx as f64),
        )
    }
}

fn rate(current: u64, previous: u64, seconds: f64) -> f64 {
    if seconds > 0.0 {
        current.saturating_sub(previous) as f64 / seconds
    } else {
        0.0
    }
}

fn units(mut bytes: f64) -> String {
    for unit in ["B", "KiB", "MiB", "GiB", "TiB"] {
        if bytes < 1024.0 || unit == "TiB" {
            return format!("{bytes:.1} {unit}");
        }
        bytes /= 1024.0;
    }
    unreachable!()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handles_counter_reset_and_elapsed_time() {
        assert_eq!(rate(2048, 1024, 0.5), 2048.0);
        assert_eq!(rate(10, 100, 1.0), 0.0);
        assert_eq!(rate(100, 0, 0.0), 0.0);
        assert_eq!(units(1024.0), "1.0 KiB");
    }

    #[test]
    fn detach_preserves_totals_and_resets_rates() {
        let source = Arc::new(FlowStat::new());
        source.incr_tx(1024);
        let mut traffic = Traffic::default();
        traffic.attach(source);
        traffic.detach();
        assert_eq!(traffic.tx, 1024);
        assert_eq!(traffic.tx_rate, 0.0);
    }
}
