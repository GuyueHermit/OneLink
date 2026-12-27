//! Passive, process-local estimates. No probe requests, traffic contents,
//! destinations or persistent per-user history. A sample may inform the next
//! connection but never replaces the carrier of a healthy stream.
use super::{History, PathKind, Profile, Settings};
use std::{sync::Arc, time::Duration};
use tokio::time::Instant;

const FRESH: Duration = Duration::from_secs(75);
const COOLDOWN: Duration = Duration::from_secs(12);

#[derive(Default, Clone, Copy)]
pub(super) struct Recent {
    last: Option<Instant>,
    mbps: f64,
    samples: u8,
    loss: Option<Instant>,
}
impl Recent {
    fn push(&mut self, mbps: f64, now: Instant) {
        if !mbps.is_finite() || mbps <= 0. {
            return;
        }
        if self
            .last
            .is_none_or(|t| now.saturating_duration_since(t) >= FRESH)
        {
            self.samples = 0;
            self.mbps = mbps;
        } else {
            self.mbps = 0.65 * self.mbps + 0.35 * mbps;
        }
        self.last = Some(now);
        self.samples = self.samples.saturating_add(1);
    }

    pub(super) fn failed(&mut self) {
        self.loss = Some(Instant::now());
        self.samples = 0;
        self.last = None;
    }

    fn cooling(&self, now: Instant) -> bool {
        self.loss
            .is_some_and(|t| now.saturating_duration_since(t) < COOLDOWN)
    }

    fn estimate(&self, now: Instant) -> Option<f64> {
        (self.samples >= 2 && now.saturating_duration_since(self.last?) < FRESH)
            .then_some(self.mbps)
    }
}

impl History {
    pub(super) fn live_choice(&self, profile: Profile, now: Instant) -> Option<PathKind> {
        if !matches!(profile, Profile::Browser | Profile::Balanced) {
            return None;
        }
        let [q, t, _] = self.paths;
        // Avoid spending real requests retrying a recently failed path on every
        // 16th connection of a burst. The other path still has normal fallback.
        match (q.recent.cooling(now), t.recent.cooling(now)) {
            (true, false) => return Some(PathKind::Tcp),
            (false, true) => return Some(PathKind::Quic),
            (true, true) => return None,
            _ => {}
        }
        if !q.seen || !t.seen || q.failures != 0 || t.failures != 0 {
            return None;
        }
        let (q_rate, t_rate) = (q.recent.estimate(now)?, t.recent.estimate(now)?);
        // Require both a material rate gap and >=20% lower estimated time for
        // a 4 MiB transfer, including setup. For small deltas use normal scoring.
        let q_ms = q.setup_ms + 33_554.432 / q_rate;
        let t_ms = t.setup_ms + 33_554.432 / t_rate;
        if q_rate >= t_rate * 1.5 && q_ms <= t_ms * 0.8 {
            Some(PathKind::Quic)
        } else if t_rate >= q_rate * 1.5 && t_ms <= q_ms * 0.8 {
            Some(PathKind::Tcp)
        } else {
            None
        }
    }
}

#[derive(Default)]
struct Meter {
    first: Option<Instant>,
    last: Option<Instant>,
    bytes: usize,
    records: usize,
}
impl Meter {
    fn record(&mut self, size: usize, now: Instant) -> Option<f64> {
        if size == 0 {
            return None;
        }
        // The player may fill a buffer, wait, then request another segment.
        // Do not average in that pause, or charge time before the first byte.
        if self
            .last
            .is_none_or(|t| now.saturating_duration_since(t) >= Duration::from_millis(750))
        {
            self.first = Some(now);
            self.last = Some(now);
            self.bytes = 0;
            self.records = 0;
            return None;
        }
        self.last = Some(now);
        self.bytes = self.bytes.saturating_add(size);
        self.records += 1;
        let elapsed = now.saturating_duration_since(self.first?);
        if elapsed < Duration::from_millis(900) {
            return None;
        }
        let sample = (self.bytes >= 32 * 1024 && self.records >= 4)
            .then_some(self.bytes as f64 * 8e-6 / elapsed.as_secs_f64());
        self.bytes = 0;
        self.records = 0;
        self.first = Some(now);
        sample
    }
}

pub(super) fn observer(cfg: &Arc<Settings>, kind: PathKind, sample: bool) -> crate::wire::Observer {
    let settings = Arc::clone(cfg);
    let mut meter = Meter::default();
    Box::new(move |n| {
        if settings.activity.reporting {
            settings.activity.record(kind, n);
        }
        if !sample {
            return;
        }
        let now = Instant::now();
        if let Some(rate) = meter.record(n, now) {
            settings
                .history
                .lock()
                .unwrap()
                .sample(kind)
                .recent
                .push(rate, now);
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use PathKind::{Quic, Tcp};

    #[test]
    fn ignore_quiet_and_sparse_periods() {
        let mut meter = Meter::default();
        let n = Instant::now();
        for i in 0..=8 {
            assert_eq!(
                meter.record(16384, n + Duration::from_millis(i * 100)),
                None
            );
        }
        assert_eq!(meter.record(16384, n + Duration::from_secs(8)), None);
        for i in 1..=8 {
            assert_eq!(
                meter.record(16384, n + Duration::from_millis(8000 + i * 100)),
                None
            );
        }
        let v = meter
            .record(16384, n + Duration::from_millis(8900))
            .unwrap();
        assert!((v - 1.31072).abs() < 0.00001);
        for i in 90..130 {
            assert_eq!(meter.record(512, n + Duration::from_millis(i * 100)), None);
        }
    }

    #[test]
    fn paired_evidence_ages_out_and_never_drives_fixed_paths() {
        let now = Instant::now();
        let mut h = History::default();
        h.sample(Quic).success(300.);
        h.sample(Tcp).success(470.);
        for i in 1..=2 {
            h.sample(Quic).recent.push(3., now);
            h.sample(Tcp).recent.push(35., now);
            assert_eq!(
                h.live_choice(Profile::Browser, now),
                (i == 2).then_some(Tcp)
            );
        }
        assert_eq!(h.live_choice(Profile::Interactive, now), None);
        assert_eq!(h.live_choice(Profile::Browser, now + FRESH), None);
        for _ in 0..2 {
            h.sample(Quic).recent.push(48., now + FRESH);
            h.sample(Tcp).recent.push(44., now + FRESH);
        }
        assert_eq!(h.live_choice(Profile::Browser, now + FRESH), None);
    }

    #[test]
    fn one_failed_carrier_does_not_get_forced_on_bursts() {
        let mut h = History::default();
        h.sample(Quic).success(55.);
        h.sample(Tcp).success(140.);
        h.sample(Quic).finish(0, Duration::ZERO, true);
        h.sample(Quic).success(55.); // Another handshake finishing late.
        for _ in 0..48 {
            assert_eq!(h.choose(Profile::Browser), Tcp);
        }
        assert_eq!(
            h.live_choice(Profile::Browser, Instant::now() + COOLDOWN),
            None
        );
    }
}
