//! Opt-in monotonic drain controller. The SIP owner decides what is quiescent.
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Decision {
    Serving,
    Draining,
    Complete,
    TimedOut,
}

pub(super) struct Maintenance {
    timeout: Duration,
    deadline: Option<Instant>,
}
impl Maintenance {
    pub(super) fn new(timeout: Duration) -> Self {
        Self {
            timeout,
            deadline: None,
        }
    }
    /// Repeated termination signals do not extend or restart a drain.
    pub(super) fn begin(&mut self, now: Instant) {
        if self.deadline.is_none() {
            self.deadline = Some(now.checked_add(self.timeout).unwrap_or(now));
        }
    }
    pub(super) fn draining(&self) -> bool {
        self.deadline.is_some()
    }
    pub(super) fn poll(&self, now: Instant, quiescent: bool) -> Decision {
        match self.deadline {
            None => Decision::Serving,
            Some(deadline) if now >= deadline => Decision::TimedOut,
            Some(_) if quiescent => Decision::Complete,
            Some(_) => Decision::Draining,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn active_work_delays_completion_and_repeated_signal_does_not_extend_deadline() {
        let start = Instant::now();
        let mut drain = Maintenance::new(Duration::from_secs(5));
        assert_eq!(drain.poll(start, true), Decision::Serving);
        drain.begin(start);
        drain.begin(start + Duration::from_secs(4));
        assert!(drain.draining());
        assert_eq!(
            drain.poll(start + Duration::from_secs(4), false),
            Decision::Draining
        );
        assert_eq!(
            drain.poll(start + Duration::from_secs(5), false),
            Decision::TimedOut
        );
        assert_eq!(
            drain.poll(start + Duration::from_secs(5), true),
            Decision::TimedOut
        );
    }

    #[test]
    fn idle_work_completes_without_waiting_for_timeout() {
        let start = Instant::now();
        let mut drain = Maintenance::new(Duration::from_secs(5));
        drain.begin(start);
        assert_eq!(drain.poll(start, true), Decision::Complete);
    }
}
