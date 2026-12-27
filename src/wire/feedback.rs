//! Missing transport feedback is only a hint to start the *normal* authenticated
//! resume. It never acknowledges a record, opens a second target or extends a
//! deadline. No timer runs on a quiet link without a recent downstream burst.
use std::time::Duration;
use tokio::time::Instant;

const QUIET: Duration = Duration::from_millis(600);
const MIN_WAIT: Duration = Duration::from_millis(900);

#[derive(Clone, Copy)]
struct Counters {
    tx: u64,
    packets: u64,
    probes: u64,
    acks: u64,
    stream: u64,
}

impl From<quinn::ConnectionStats> for Counters {
    fn from(s: quinn::ConnectionStats) -> Self {
        Self {
            tx: s.frame_tx.stream,
            packets: s.udp_tx.datagrams,
            probes: s.frame_tx.ping.saturating_add(s.frame_tx.immediate_ack),
            acks: s.frame_rx.acks,
            stream: s.frame_rx.stream,
        }
    }
}

impl Counters {
    fn unanswered(self, later: Self) -> bool {
        // Require a STREAM send and another ACK-eliciting frame across at
        // least two datagrams. QUIC probes can be PING or IMMEDIATE_ACK
        // instead of another STREAM. Any ACK or incoming STREAM suppresses
        // the early transition, including delayed or out-of-order feedback.
        later.packets.saturating_sub(self.packets) >= 2
            && later.tx > self.tx
            && (later.tx.saturating_sub(self.tx) >= 2 || later.probes > self.probes)
            && later.acks == self.acks
            && later.stream == self.stream
    }
}

fn wait(initial: Option<Duration>, current: Duration) -> Duration {
    initial
        .unwrap_or_default()
        .max(current)
        .saturating_mul(4)
        .saturating_add(Duration::from_millis(150))
        .max(MIN_WAIT)
}

#[derive(Default)]
pub(super) struct Feedback {
    pending: Option<(Instant, Counters)>,
    sent: Option<Instant>,
}

pub(super) enum Action {
    Heartbeat,
    Lost,
    Keep,
}

impl Feedback {
    pub(super) fn progress(&mut self) {
        self.pending = None;
    }

    pub(super) fn wake(&self, seen: Instant) -> Option<Instant> {
        if let Some((deadline, _)) = self.pending {
            return Some(deadline);
        }
        let start = seen + QUIET;
        // At most one early heartbeat per native heartbeat interval. A
        // successful check of this pause never schedules a second one.
        self.sent
            .is_none_or(|t| start >= t + super::NATIVE_HEARTBEAT)
            .then_some(start)
    }

    pub(super) fn check(
        &mut self,
        connection: &quinn::Connection,
        initial: Option<Duration>,
        normal: Instant,
    ) -> Action {
        let now = Instant::now();
        let stats = connection.stats();
        if let Some((_, before)) = self.pending.take() {
            return if before.unanswered(stats.into()) {
                Action::Lost
            } else {
                Action::Keep
            };
        }
        self.sent = Some(now);
        let budget = wait(initial, stats.path.rtt);
        if now + budget >= normal {
            return Action::Keep;
        }
        self.pending = Some((now + budget, stats.into()));
        Action::Heartbeat
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn no_decision_without_transmission_retry_and_missing_feedback() {
        let first = Counters {
            tx: 5,
            packets: 9,
            probes: 1,
            acks: 4,
            stream: 6,
        };
        let later = Counters {
            tx: 7,
            packets: 11,
            ..first
        };
        assert!(first.unanswered(later));
        assert!(first.unanswered(Counters {
            tx: 6,
            probes: 2,
            ..later
        }));
        assert!(!first.unanswered(Counters {
            tx: 5,
            probes: 3,
            ..later
        }));
        assert!(!first.unanswered(Counters {
            packets: 10,
            ..later
        }));
        assert!(!first.unanswered(first));
        assert!(!first.unanswered(Counters { tx: 6, ..later }));
        assert!(!first.unanswered(Counters { acks: 5, ..later }));
        assert!(!first.unanswered(Counters { stream: 7, ..later }));
    }

    #[test]
    fn rtt_guard_and_normal_resumption_of_idle_periods() {
        let ms = Duration::from_millis;
        assert_eq!(wait(Some(ms(160)), ms(90)), ms(900));
        assert_eq!(wait(Some(ms(90)), ms(400)), ms(1750));
        assert_eq!(wait(Some(ms(600)), ms(400)), ms(2550));
        let start = Instant::now();
        let mut f = Feedback::default();
        assert_eq!(f.wake(start), Some(start + QUIET));
        f.sent = Some(start + QUIET);
        f.pending = Some((
            start + ms(1500),
            Counters {
                tx: 1,
                packets: 2,
                probes: 0,
                acks: 2,
                stream: 3,
            },
        ));
        assert_eq!(f.wake(start), Some(start + ms(1500)));
        f.progress();
        assert_eq!(f.wake(start + ms(40)), None);
        assert_eq!(f.wake(start + ms(2000)), Some(start + ms(2600)));
    }
}
