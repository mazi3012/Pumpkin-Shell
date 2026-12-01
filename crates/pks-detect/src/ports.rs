//! Detection of new TCP listeners in a sandbox, by polling (PRD FR-PUB, phase 20.1).
//!
//! The host reads the sandbox's listen table on an interval and reports each
//! port that was not listening at the previous poll. Detection only reports.
//! It opens no port: a port is reachable from the host only after the user
//! approves it (phase 20.3).

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// How often the listen table is read (phase 20.1: every 2 seconds).
pub const POLL_INTERVAL: Duration = Duration::from_secs(2);

/// Tracks the ports seen at the previous poll.
#[derive(Debug, Default)]
pub struct PortWatch {
    previous: Vec<u16>,
}

impl PortWatch {
    /// A watch that has seen no ports yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Records one poll and returns the ports that are listening now but were
    /// not listening at the previous poll, in ascending order.
    pub fn observe(&mut self, listening: &[u16]) -> Vec<u16> {
        let mut now: Vec<u16> = listening.to_vec();
        now.sort_unstable();
        now.dedup();
        let fresh = now
            .iter()
            .copied()
            .filter(|port| self.previous.binary_search(port).is_err())
            .collect();
        self.previous = now;
        fresh
    }
}

/// Polls `read` every `interval` until `stop` is set, and calls `on_new` for
/// each newly seen port. The first poll reports every port already listening.
pub fn poll(
    mut read: impl FnMut() -> Vec<u16>,
    interval: Duration,
    stop: &AtomicBool,
    mut on_new: impl FnMut(u16),
) {
    let mut watch = PortWatch::new();
    while !stop.load(Ordering::Relaxed) {
        for port in watch.observe(&read()) {
            on_new(port);
        }
        let wake = Instant::now() + interval;
        while Instant::now() < wake && !stop.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[test]
    fn a_port_is_reported_once_when_it_starts_listening() {
        let mut watch = PortWatch::new();
        assert_eq!(watch.observe(&[]), Vec::<u16>::new());
        assert_eq!(watch.observe(&[3000]), vec![3000]);
        assert_eq!(watch.observe(&[3000]), Vec::<u16>::new());
    }

    #[test]
    fn new_ports_are_reported_in_ascending_order_without_duplicates() {
        let mut watch = PortWatch::new();
        assert_eq!(watch.observe(&[8080, 3000, 3000]), vec![3000, 8080]);
    }

    #[test]
    fn a_port_that_closes_before_the_next_poll_is_never_reported() {
        let mut watch = PortWatch::new();
        assert!(watch.observe(&[]).is_empty());
        assert!(watch.observe(&[]).is_empty());
    }

    #[test]
    fn a_port_that_closes_and_reopens_is_reported_again() {
        let mut watch = PortWatch::new();
        assert_eq!(watch.observe(&[3000]), vec![3000]);
        assert!(watch.observe(&[]).is_empty());
        assert_eq!(watch.observe(&[3000]), vec![3000]);
    }

    #[test]
    fn poll_reports_a_new_port_and_stops_when_asked() {
        let stop = AtomicBool::new(false);
        let found = Mutex::new(Vec::new());
        let mut polls = 0;
        poll(
            || {
                polls += 1;
                if polls == 2 { vec![5000] } else { Vec::new() }
            },
            Duration::from_millis(10),
            &stop,
            |port| {
                found.lock().unwrap().push(port);
                stop.store(true, Ordering::Relaxed);
            },
        );
        assert_eq!(*found.lock().unwrap(), vec![5000]);
    }

    #[test]
    fn poll_returns_at_once_when_the_stop_flag_is_already_set() {
        let stop = AtomicBool::new(true);
        let mut polls = 0;
        poll(
            || {
                polls += 1;
                Vec::new()
            },
            POLL_INTERVAL,
            &stop,
            |_| {},
        );
        assert_eq!(polls, 0);
    }
}
