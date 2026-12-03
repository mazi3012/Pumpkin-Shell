//! The report `doctor` prints. Every platform builds its checks as a list of [`Check`]
//! values, and this module prints them as text or JSON and decides the exit code.

use std::process::ExitCode;

use pks_core::Finding;
use serde::Serialize;

/// Outcome of one check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Pass,
    Warn,
    Fail,
}

/// Result of one check, with a one-line fix when the check does not pass.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Check {
    pub name: &'static str,
    pub status: Status,
    pub detail: String,
    pub fix: Option<String>,
    pub finding: Option<Finding>,
}

impl Check {
    pub(super) fn pass(name: &'static str, detail: impl Into<String>) -> Self {
        Self {
            name,
            status: Status::Pass,
            detail: detail.into(),
            fix: None,
            finding: None,
        }
    }

    pub(super) fn warn(
        name: &'static str,
        detail: impl Into<String>,
        fix: impl Into<String>,
    ) -> Self {
        Self {
            name,
            status: Status::Warn,
            detail: detail.into(),
            fix: Some(fix.into()),
            finding: None,
        }
    }

    pub(super) fn fail(
        name: &'static str,
        detail: impl Into<String>,
        fix: impl Into<String>,
    ) -> Self {
        Self {
            name,
            status: Status::Fail,
            detail: detail.into(),
            fix: Some(fix.into()),
            finding: None,
        }
    }
}

/// True when any check failed. Warnings do not count (decision of 2026-11-20).
#[must_use]
pub fn has_failure(checks: &[Check]) -> bool {
    checks.iter().any(|check| check.status == Status::Fail)
}

/// Prints the report, as JSON when `json` is set, and returns the exit code: failure when a
/// check failed, and 2 when the report could not be encoded as JSON.
pub fn finish(checks: &[Check], json: bool) -> ExitCode {
    if json {
        match serde_json::to_string_pretty(checks) {
            Ok(text) => println!("{text}"),
            Err(error) => {
                eprintln!("doctor: could not encode the report as JSON: {error}");
                return ExitCode::from(2);
            }
        }
    } else {
        print_human(checks);
    }
    if has_failure(checks) {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

fn print_human(checks: &[Check]) {
    for check in checks {
        let label = match check.status {
            Status::Pass => "PASS",
            Status::Warn => "WARN",
            Status::Fail => "FAIL",
        };
        println!("[{label}] {}: {}", check.name, check.detail);
        if let Some(fix) = &check.fix {
            println!("       fix: {fix}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failed_check_fails_the_run_and_a_warning_does_not() {
        let warn = Check::warn("w", "watch", "do this");
        let pass = Check::pass("p", "fine");
        let fail = Check::fail("f", "broken", "fix it");
        assert!(!has_failure(&[pass.clone(), warn.clone()]));
        assert!(has_failure(&[pass, warn, fail]));
    }
}
