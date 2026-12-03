//! `pumpkin-shell doctor`: tells the user whether this machine can run the
//! sandbox, and how to fix each problem (PRD FR-CLI, Phase 3; Windows, Phase 16b).

#[cfg(any(target_os = "linux", windows))]
mod report;

#[cfg(target_os = "linux")]
mod checks;
#[cfg(target_os = "linux")]
mod probe;
#[cfg(windows)]
mod windows;

use std::process::ExitCode;

/// Kiro install directory checked for tamperable files (PRD §1, row 12).
#[cfg(target_os = "linux")]
const KIRO_INSTALL: &str = "/usr/share/kiro";

/// Runs every check for this platform, prints the report, and returns failure when any check fails.
#[cfg(any(target_os = "linux", windows))]
pub fn run(json: bool) -> ExitCode {
    #[cfg(target_os = "linux")]
    let checks = collect();
    #[cfg(windows)]
    let checks = windows::collect();
    report::finish(&checks, json)
}

/// No checks exist for this platform yet.
#[cfg(not(any(target_os = "linux", windows)))]
pub fn run(_json: bool) -> ExitCode {
    eprintln!("doctor: checks exist only for Linux and Windows.");
    ExitCode::from(2)
}

#[cfg(target_os = "linux")]
fn collect() -> Vec<report::Check> {
    use checks::{
        bwrap_check, display_check, ide_check, kernel_check, landlock_check, popup_check,
        seccomp_check, userns_check,
    };
    let (wayland, x11) = probe::display_session();
    let kiro = match probe::scan_ide_install(std::path::Path::new(KIRO_INSTALL)) {
        Ok(scan) => ide_check(KIRO_INSTALL, scan),
        Err(error) => report::Check::warn(
            "IDE install permissions",
            format!("could not scan {KIRO_INSTALL}: {error}"),
            "Run doctor with read access to the IDE install.",
        ),
    };
    vec![
        kernel_check(&probe::kernel_release().unwrap_or_default()),
        bwrap_check(probe::bwrap_version().as_deref()),
        userns_check(probe::bwrap_userns_ok(), probe::apparmor_restrict_userns()),
        landlock_check(probe::landlock_abi()),
        seccomp_check(probe::seccomp_notify_supported()),
        display_check(wayland, x11),
        popup_check(probe::zenity_installed(), wayland || x11),
        kiro,
    ]
}
