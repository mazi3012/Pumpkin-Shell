//! Phase 16a, step 16.2b: the Pumpkin-Shell service. These tests register real
//! services under random names, copied from this build into a Program Files test
//! folder. They must run from an administrator shell. Without administrator rights
//! they fail with a message: they are never skipped. The real service name is never used.
#![cfg(windows)]

use std::path::{Path, PathBuf};

use pks_sandbox::windows::service::{self, ServiceError, ServiceState};

/// A random service name and Program Files folder, removed when the test ends.
struct Fixture {
    name: String,
    folder: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        // Unique enough for one test run: time and process id.
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let hex = format!("{:08x}", (nanos as u32) ^ std::process::id());
        let program_files = match std::env::var_os("ProgramFiles") {
            Some(value) => PathBuf::from(value),
            None => panic!("ProgramFiles is not set"),
        };
        Self {
            name: format!("PKSTest{hex}"),
            folder: program_files.join(format!("PKS-Test-{hex}")),
        }
    }

    /// Copies this build's `pumpkin-shell.exe` into the test folder and returns its path.
    fn protected_copy(&self) -> PathBuf {
        if let Err(error) = std::fs::create_dir_all(&self.folder) {
            panic!("create the test folder: {error}");
        }
        let target = self.folder.join("pumpkin-shell.exe");
        if let Err(error) = std::fs::copy(env!("CARGO_BIN_EXE_pumpkin-shell"), &target) {
            panic!("copy the test binary: {error}");
        }
        target
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        // Best effort: a failed test must not leave a service behind.
        if matches!(service::state(&self.name), Ok(ServiceState::Running)) {
            let _ = service::stop(&self.name);
        }
        let _ = service::uninstall(&self.name);
        // The stopped service's process may still hold its file for a moment.
        for _ in 0..40 {
            if std::fs::remove_dir_all(&self.folder).is_ok() || !self.folder.exists() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(250));
        }
    }
}

fn require_administrator() {
    let elevated = match pks_sandbox::windows::account::is_elevated() {
        Ok(value) => value,
        Err(error) => panic!("read the process token: {error}"),
    };
    assert!(
        elevated,
        "these tests register services: run them from an administrator shell"
    );
}

#[test]
fn a_program_outside_program_files_is_refused() {
    require_administrator();
    let fixture = Fixture::new();
    let outside: &Path = Path::new(env!("CARGO_BIN_EXE_pumpkin-shell"));

    let result = service::install(&fixture.name, outside);
    assert!(
        matches!(result, Err(ServiceError::NotProtected(_))),
        "a program in the build folder must not run as LocalSystem: {result:?}"
    );
    assert_eq!(
        service::state(&fixture.name).expect("query the state"),
        ServiceState::Absent,
        "nothing may be registered after a refusal"
    );
}

#[test]
fn a_protected_service_installs_starts_stops_and_uninstalls() {
    require_administrator();
    let fixture = Fixture::new();
    let binary = fixture.protected_copy();

    service::install(&fixture.name, &binary).expect("install from Program Files");
    assert_eq!(
        service::state(&fixture.name).expect("query the state"),
        ServiceState::Stopped
    );

    assert!(
        matches!(
            service::install(&fixture.name, &binary),
            Err(ServiceError::Exists(_))
        ),
        "a second install must be refused"
    );

    service::start(&fixture.name).expect("start the service");
    assert_eq!(
        service::state(&fixture.name).expect("query the state"),
        ServiceState::Running
    );

    service::stop(&fixture.name).expect("stop the service");
    assert_eq!(
        service::state(&fixture.name).expect("query the state"),
        ServiceState::Stopped
    );

    service::uninstall(&fixture.name).expect("uninstall the service");
    assert_eq!(
        service::state(&fixture.name).expect("query the state"),
        ServiceState::Absent
    );
}
