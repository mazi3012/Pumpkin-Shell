//! Detection engine: severity routing, deduplication, and notifications.
//!
//! Phase 11 implements PRD FR-NOTIFY:
//! - INFO/NOTICE → log and session summary
//! - WARN → `pumpkin-shell watch`
//! - HIGH → desktop notification (`notify-send`)
//! - CRITICAL → desktop notification and pause (webhook output deferred, DECISIONS Q7)

pub mod monitor;
pub mod notify;
pub mod ports;
pub mod session;

pub use notify::Notifier;
pub use session::{PAUSED_FILE, PID_FILE, REPO_FILE, SessionInfo, read_pid};
