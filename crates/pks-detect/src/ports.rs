//! Detection of new TCP listeners in a sandbox, by polling (PRD FR-PUB, phase 20.1),
//! and the rules for which of them the user is asked about (phase 20.3).
//!
//! The host reads the sandbox's listen table on an interval and reports each
//! port that was not listening at the previous poll, and each port that stopped.
//! Detection only reports. It opens no port: a port is reachable from the host
//! only after the user approves it.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// How often the listen table is read (phase 20.1: every 2 seconds).
pub const POLL_INTERVAL: Duration = Duration::from_secs(2);

/// The most popups one session shows. A sandbox process that opens many ports
/// cannot wear the user down into clicking Open Preview.
pub const MAX_OFFERS: usize = 8;

/// What changed between two polls. Both lists are in ascending order.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Changes {
    /// Ports listening now that were not listening at the previous poll.
    pub opened: Vec<u16>,
    /// Ports that were listening at the previous poll and are not now.
    pub closed: Vec<u16>,
}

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

    /// Records one poll and returns what changed since the previous one.
    pub fn observe(&mut self, listening: &[u16]) -> Changes {
        let mut now: Vec<u16> = listening.to_vec();
        now.sort_unstable();
        now.dedup();
        let opened = now
            .iter()
            .copied()
            .filter(|port| self.previous.binary_search(port).is_err())
            .collect();
        let closed = self
            .previous
            .iter()
            .copied()
            .filter(|port| now.binary_search(port).is_err())
            .collect();
        self.previous = now;
        Changes { opened, closed }
    }
}

/// Polls `read` every `interval` until `stop` is set, and calls `on_change`
/// after each poll that changed something. The first poll reports every port
/// already listening as opened.
pub fn poll(
    mut read: impl FnMut() -> Vec<u16>,
    interval: Duration,
    stop: &AtomicBool,
    mut on_change: impl FnMut(&Changes),
) {
    let mut watch = PortWatch::new();
    while !stop.load(Ordering::Relaxed) {
        let changes = watch.observe(&read());
        if !changes.opened.is_empty() || !changes.closed.is_empty() {
            on_change(&changes);
        }
        let wake = Instant::now() + interval;
        while Instant::now() < wake && !stop.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

/// What to do with a newly listening port.
#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Show the popup.
    Ask,
    /// Say nothing: the port was denied, is shared, or is being asked about.
    Skip,
    /// The session has shown [`MAX_OFFERS`] popups. `first` is true once, so
    /// the caller reports the limit a single time.
    Limit { first: bool },
}

/// How a popup ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The user denied it, or the share could not be opened.
    Denied,
    /// The user approved it and it is open.
    Shared,
    /// The server stopped before the user answered. Not remembered, so a
    /// server that starts again is offered again.
    Gone,
}

/// Which ports have been asked about in this session.
#[derive(Debug, Default)]
pub struct OfferBook {
    asked: usize,
    pending: BTreeSet<u16>,
    denied: BTreeSet<u16>,
    shared: BTreeSet<u16>,
    limit_reported: bool,
}

impl OfferBook {
    /// An empty book.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Decides what to do with a newly listening `port`. A port that was
    /// denied stays denied for the session, even if its server restarts.
    pub fn consider(&mut self, port: u16) -> Verdict {
        if self.denied.contains(&port)
            || self.shared.contains(&port)
            || self.pending.contains(&port)
        {
            return Verdict::Skip;
        }
        if self.asked >= MAX_OFFERS {
            let first = !self.limit_reported;
            self.limit_reported = true;
            return Verdict::Limit { first };
        }
        self.asked += 1;
        self.pending.insert(port);
        Verdict::Ask
    }

    /// Records how the popup for `port` ended.
    pub fn resolve(&mut self, port: u16, outcome: Outcome) {
        self.pending.remove(&port);
        match outcome {
            Outcome::Denied => {
                self.denied.insert(port);
            }
            Outcome::Shared => {
                self.shared.insert(port);
            }
            Outcome::Gone => {}
        }
    }

    /// Records that the server on `port` stopped. A share on it ends, and the
    /// port needs a new approval if a server starts on it again.
    pub fn closed(&mut self, port: u16) {
        self.shared.remove(&port);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[test]
    fn a_port_is_reported_once_when_it_starts_listening() {
        let mut watch = PortWatch::new();
        assert_eq!(watch.observe(&[]), Changes::default());
        assert_eq!(watch.observe(&[3000]).opened, vec![3000]);
        assert_eq!(watch.observe(&[3000]), Changes::default());
    }

    #[test]
    fn new_ports_are_reported_in_ascending_order_without_duplicates() {
        let mut watch = PortWatch::new();
        assert_eq!(watch.observe(&[8080, 3000, 3000]).opened, vec![3000, 8080]);
    }

    #[test]
    fn a_port_that_closes_before_the_next_poll_is_never_reported() {
        let mut watch = PortWatch::new();
        assert_eq!(watch.observe(&[]), Changes::default());
        assert_eq!(watch.observe(&[]), Changes::default());
    }

    #[test]
    fn a_port_that_stops_is_reported_as_closed() {
        let mut watch = PortWatch::new();
        watch.observe(&[3000, 3001]);
        let changes = watch.observe(&[3001]);
        assert_eq!(changes.closed, vec![3000]);
        assert!(changes.opened.is_empty());
    }

    #[test]
    fn a_port_that_closes_and_reopens_is_reported_again() {
        let mut watch = PortWatch::new();
        assert_eq!(watch.observe(&[3000]).opened, vec![3000]);
        assert_eq!(watch.observe(&[]).closed, vec![3000]);
        assert_eq!(watch.observe(&[3000]).opened, vec![3000]);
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
            |changes| {
                found.lock().unwrap().extend(changes.opened.iter().copied());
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

    #[test]
    fn a_port_is_asked_once_while_the_popup_is_open() {
        let mut book = OfferBook::new();
        assert_eq!(book.consider(3000), Verdict::Ask);
        assert_eq!(book.consider(3000), Verdict::Skip);
    }

    #[test]
    fn a_denied_port_is_not_asked_again_in_the_session() {
        let mut book = OfferBook::new();
        assert_eq!(book.consider(3000), Verdict::Ask);
        book.resolve(3000, Outcome::Denied);
        // The server stops and starts again: still denied.
        book.closed(3000);
        assert_eq!(book.consider(3000), Verdict::Skip);
    }

    #[test]
    fn a_shared_port_needs_a_new_approval_after_its_server_stops() {
        let mut book = OfferBook::new();
        assert_eq!(book.consider(3000), Verdict::Ask);
        book.resolve(3000, Outcome::Shared);
        assert_eq!(book.consider(3000), Verdict::Skip);
        book.closed(3000);
        assert_eq!(book.consider(3000), Verdict::Ask);
    }

    #[test]
    fn a_server_that_stopped_before_the_answer_is_asked_again_when_it_returns() {
        let mut book = OfferBook::new();
        assert_eq!(book.consider(3000), Verdict::Ask);
        book.resolve(3000, Outcome::Gone);
        assert_eq!(book.consider(3000), Verdict::Ask);
    }

    #[test]
    fn the_popup_limit_stops_offers_and_is_reported_once() {
        let mut book = OfferBook::new();
        for port in 0..u16::try_from(MAX_OFFERS).unwrap() {
            assert_eq!(book.consider(4000 + port), Verdict::Ask);
        }
        assert_eq!(book.consider(5000), Verdict::Limit { first: true });
        assert_eq!(book.consider(5001), Verdict::Limit { first: false });
    }
}
