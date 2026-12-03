//! `doctor` checks for Windows (PRD section 6.2, Phase 16b step 16.8). Each check reads one
//! piece of state and changes nothing. A failure names the command that fixes it.

use std::path::{Path, PathBuf};

use pks_sandbox::windows::account::{self, SANDBOX_ACCOUNT};
use pks_sandbox::windows::service::{self, SERVICE_NAME, ServiceState};

use super::report::Check;

/// The IDE copy the sandbox account runs: `%ProgramFiles%\Pumpkin-Shell\ide\kiro\Kiro.exe`
/// (see `windows ide install`).
const KIRO_PROGRAM: &str = "Kiro.exe";

/// Runs every Windows check, in report order.
pub fn collect() -> Vec<Check> {
    let account = account::lookup_account_sid(SANDBOX_ACCOUNT)
        .map(|sid| sid.is_some())
        .map_err(|error| error.to_string());
    let state = service::state(SERVICE_NAME).map_err(|error| error.to_string());
    vec![
        account_check(account),
        service_check(state),
        ide_check(kiro_program().as_deref()),
        filters_check(),
    ]
}

fn account_check(found: Result<bool, String>) -> Check {
    match found {
        Ok(true) => Check::pass("Sandbox account", format!("{SANDBOX_ACCOUNT} exists")),
        Ok(false) => Check::fail(
            "Sandbox account",
            format!("{SANDBOX_ACCOUNT} does not exist"),
            "run `pumpkin-shell windows install` in an administrator shell",
        ),
        Err(error) => Check::warn(
            "Sandbox account",
            format!("could not look it up: {error}"),
            "run doctor again from an administrator shell",
        ),
    }
}

fn service_check(state: Result<ServiceState, String>) -> Check {
    match state {
        Ok(ServiceState::Running) => Check::pass("Service", format!("{SERVICE_NAME} is running")),
        Ok(ServiceState::Stopped) => Check::fail(
            "Service",
            format!("{SERVICE_NAME} is stopped"),
            "run `pumpkin-shell windows service start` in an administrator shell",
        ),
        Ok(ServiceState::Absent) => Check::fail(
            "Service",
            format!("{SERVICE_NAME} is not installed"),
            "run `pumpkin-shell windows service install` in an administrator shell",
        ),
        Ok(_) => Check::warn(
            "Service",
            format!("{SERVICE_NAME} is changing state"),
            "wait a moment and run doctor again",
        ),
        Err(error) => Check::warn(
            "Service",
            format!("could not read its state: {error}"),
            "run doctor again from a normal shell",
        ),
    }
}

fn ide_check(program: Option<&Path>) -> Check {
    match program {
        None => Check::warn(
            "Kiro copy",
            "ProgramFiles is not set",
            "run doctor again from a normal shell",
        ),
        Some(path) if path.is_file() => {
            Check::pass("Kiro copy", format!("{} is installed", path.display()))
        }
        Some(path) => Check::fail(
            "Kiro copy",
            format!("{} is missing", path.display()),
            "install Kiro, then run `pumpkin-shell windows ide install` in an administrator shell",
        ),
    }
}

/// The network filters exist only while a session runs, and reading them needs an
/// administrator shell. This check says so instead of guessing.
fn filters_check() -> Check {
    Check::warn(
        "Network filters",
        "installed by the service for each session; doctor does not read them",
        "start a session and check that Kiro's requests reach the proxy on 127.0.0.1:3129",
    )
}

fn kiro_program() -> Option<PathBuf> {
    let mut path = PathBuf::from(std::env::var_os("ProgramFiles")?);
    path.push("Pumpkin-Shell");
    path.push("ide");
    path.push("kiro");
    path.push(KIRO_PROGRAM);
    Some(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::doctor::report::Status;

    #[test]
    fn a_missing_account_or_service_fails_with_its_fix() {
        let account = account_check(Ok(false));
        assert_eq!(account.status, Status::Fail);
        assert!(
            account
                .fix
                .as_deref()
                .is_some_and(|fix| fix.contains("windows install"))
        );

        let stopped = service_check(Ok(ServiceState::Stopped));
        assert_eq!(stopped.status, Status::Fail);
        assert!(
            stopped
                .fix
                .as_deref()
                .is_some_and(|fix| fix.contains("service start"))
        );

        let absent = service_check(Ok(ServiceState::Absent));
        assert_eq!(absent.status, Status::Fail);
        assert!(
            absent
                .fix
                .as_deref()
                .is_some_and(|fix| fix.contains("service install"))
        );
    }

    #[test]
    fn a_running_service_and_an_existing_account_pass() {
        assert_eq!(account_check(Ok(true)).status, Status::Pass);
        assert_eq!(
            service_check(Ok(ServiceState::Running)).status,
            Status::Pass
        );
    }

    #[test]
    fn a_failed_probe_is_a_warning_not_a_pass() {
        assert_eq!(account_check(Err("denied".to_owned())).status, Status::Warn);
        assert_eq!(service_check(Err("denied".to_owned())).status, Status::Warn);
    }

    #[test]
    fn a_missing_kiro_copy_fails_and_names_the_install_command() {
        let missing = ide_check(Some(Path::new(r"C:\no\such\Kiro.exe")));
        assert_eq!(missing.status, Status::Fail);
        assert!(
            missing
                .fix
                .as_deref()
                .is_some_and(|fix| fix.contains("ide install"))
        );
    }

    #[test]
    fn the_filters_are_never_reported_as_passing() {
        assert_eq!(filters_check().status, Status::Warn);
    }
}
