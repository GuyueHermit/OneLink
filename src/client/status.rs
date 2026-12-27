//! Optional, aggregate process status for the desktop parent. No peer input,
//! endpoint, identity or process arguments are included in the report.
use super::PathKind;
use std::{
    sync::{
        atomic::{AtomicU64, Ordering},
        Mutex,
    },
    time::Duration,
};
use tokio::time::Instant;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Counts {
    quic: u32,
    tcp: u32,
    h2: u32,
    recovering: u32,
    recovered: u64,
    failed: u64,
    resume_ms: u64,
}

impl Counts {
    fn path(&mut self, p: PathKind) -> &mut u32 {
        match p {
            PathKind::Quic => &mut self.quic,
            PathKind::Tcp => &mut self.tcp,
            PathKind::H2 => &mut self.h2,
        }
    }
}

#[derive(Default)]
pub(super) struct Activity {
    counts: Mutex<Counts>,
    delivered: [AtomicU64; 3],
    pub(super) reporting: bool,
}

/// A verified stream can be on a carrier, in recovery, or closed. Merely
/// waiting for a first handshake never increments the recovery counters.
pub(super) struct Live<'a> {
    activity: &'a Activity,
    current: Option<PathKind>,
    resuming: Option<Instant>,
}

impl Activity {
    pub(super) fn session(&self) -> Live<'_> {
        Live {
            activity: self,
            current: None,
            resuming: None,
        }
    }
    fn counts(&self) -> Counts {
        *self.counts.lock().unwrap()
    }
    pub(super) fn record(&self, kind: PathKind, bytes: usize) {
        let slot = match kind {
            PathKind::Quic => 0,
            PathKind::Tcp => 1,
            PathKind::H2 => 2,
        };
        self.delivered[slot].fetch_add(bytes as u64, Ordering::Relaxed);
    }

    fn rates(&self, elapsed: Duration) -> [u64; 3] {
        // Count only payload actually committed to local applications.
        // A delayed scheduler tick must not magnify the apparent rate.
        std::array::from_fn(|i| {
            let bytes = self.delivered[i].swap(0, Ordering::Relaxed);
            (bytes as f64 / elapsed.as_secs_f64().max(0.001)).round() as u64
        })
    }

    pub(super) fn with_reporting(reporting: bool) -> Self {
        Self {
            reporting,
            ..Self::default()
        }
    }
}

impl Live<'_> {
    pub(super) fn connected(&mut self, kind: PathKind) {
        let mut now = self.activity.counts.lock().unwrap();
        if let Some(old) = self.current.replace(kind) {
            *now.path(old) -= 1;
        }
        if let Some(start) = self.resuming.take() {
            now.recovering -= 1;
            now.recovered = now.recovered.saturating_add(1);
            now.resume_ms = start.elapsed().as_millis() as u64;
        }
        *now.path(kind) += 1;
    }

    pub(super) fn lost(&mut self) {
        if let Some(old) = self.current.take() {
            let mut now = self.activity.counts.lock().unwrap();
            *now.path(old) -= 1;
            now.recovering += 1;
            self.resuming = Some(Instant::now());
        }
    }
}

impl Drop for Live<'_> {
    fn drop(&mut self) {
        let mut now = self.activity.counts.lock().unwrap();
        if let Some(old) = self.current {
            *now.path(old) -= 1;
        }
        if self.resuming.is_some() {
            now.recovering -= 1;
            now.failed = now.failed.saturating_add(1);
        }
    }
}

pub(super) async fn report(cfg: std::sync::Weak<super::Settings>) {
    let mut last = None;
    let mut start = Instant::now();
    while let Some((now, rates)) = cfg.upgrade().map(|app| {
        let tick = Instant::now();
        let rates = app.activity.rates(tick - start);
        start = tick;
        (app.activity.counts(), rates)
    }) {
        if last != Some((now, rates)) {
            let [q, t, h] = rates;
            eprintln!(
                "event=link_stats quic={} tcp={} h2={} recovering={} recovered={} failed={} q_Bps={q} t_Bps={t} h_Bps={h} resume_ms={}",
                now.quic, now.tcp, now.h2, now.recovering, now.recovered, now.failed, now.resume_ms
            );
            last = Some((now, rates));
        }
        tokio::time::sleep(Duration::from_millis(650)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn verified_switches_failures_and_cancellation_account_once() {
        let activity = Activity::default();
        {
            let mut one = activity.session();
            let mut two = activity.session();
            drop(activity.session());
            one.connected(PathKind::Quic);
            two.connected(PathKind::Tcp);
            assert_eq!(
                activity.counts(),
                Counts {
                    quic: 1,
                    tcp: 1,
                    ..Default::default()
                }
            );
            one.lost();
            one.lost();
            assert_eq!(
                activity.counts(),
                Counts {
                    tcp: 1,
                    recovering: 1,
                    ..Default::default()
                }
            );
            tokio::time::advance(Duration::from_millis(780)).await;
            one.connected(PathKind::Tcp);
            two.lost();
            drop(two);
            assert_eq!(
                activity.counts(),
                Counts {
                    tcp: 1,
                    recovered: 1,
                    resume_ms: 780,
                    failed: 1,
                    ..Default::default()
                }
            );
        }
        assert_eq!(
            activity.counts(),
            Counts {
                recovered: 1,
                resume_ms: 780,
                failed: 1,
                ..Default::default()
            }
        );
    }

    #[test]
    fn rates_are_per_path_time_normalized_and_reset() {
        let app = Activity::with_reporting(true);
        app.record(PathKind::Tcp, 10_000);
        app.record(PathKind::Quic, 500);
        app.record(PathKind::Tcp, 15_000);
        app.record(PathKind::H2, 375);
        assert_eq!(app.rates(Duration::from_millis(1250)), [400, 20_000, 300]);
        assert_eq!(app.rates(Duration::from_millis(650)), [0; 3]);
    }

    #[test]
    fn no_count_on_manual_switch_or_first_handshake() {
        let activity = Activity::default();
        let mut flow = activity.session();
        assert_eq!(activity.counts(), Counts::default());
        flow.connected(PathKind::Quic);
        flow.connected(PathKind::Tcp);
        drop(flow);
        let mut other = activity.session();
        other.connected(PathKind::H2);
        assert_eq!(
            activity.counts(),
            Counts {
                h2: 1,
                ..Default::default()
            }
        );
        drop(other);
        assert_eq!(activity.counts(), Counts::default());
    }
}
