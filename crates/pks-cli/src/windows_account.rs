//! `pumpkin-shell windows`: the sandbox account and the Pumpkin-Shell service
//! (Phase 16a). Install, uninstall, and service changes need an administrator
//! PowerShell or Command Prompt.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Subcommand;
use pks_sandbox::windows::account::{self, SANDBOX_ACCOUNT};
use pks_sandbox::windows::service::{self, SERVICE_NAME, ServiceError, ServiceState};

#[derive(Subcommand)]
pub enum WindowsCommand {
    /// Set up the whole Windows sandbox: the sandbox account, the service, and the Kiro copy.
    /// Run it from an administrator shell. An existing account or service is kept; the Kiro
    /// copy is replaced on every run, so a Kiro update is picked up.
    Install {
        /// The Kiro install folder to copy. Default: %LOCALAPPDATA%\Programs\Kiro.
        #[arg(long = "kiro-source")]
        kiro_source: Option<PathBuf>,
    },
    /// Remove the service and its Kiro copy, then the sandbox account. Run it from an administrator shell.
    Uninstall,
    /// The Pumpkin-Shell service (LocalSystem).
    Service {
        #[command(subcommand)]
        command: ServiceCommand,
    },
    /// The IDE copy that the sandbox account runs.
    Ide {
        #[command(subcommand)]
        command: IdeCommand,
    },
    /// Internal: the program the Service Control Manager runs.
    #[command(hide = true)]
    ServiceHost {
        /// Service name to serve.
        #[arg(long)]
        name: String,
        /// SID text of the account allowed to use the request pipe.
        #[arg(long)]
        owner_sid: String,
    },
}

#[derive(Subcommand)]
pub enum IdeCommand {
    /// Copy Kiro to Program Files, where the sandbox account runs it. Replaces an older copy.
    Install {
        /// The Kiro install folder to copy. Default: %LOCALAPPDATA%\Programs\Kiro.
        #[arg(long)]
        source: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
pub enum ServiceCommand {
    /// Copy this program to Program Files and register the service (manual start).
    Install,
    /// Stop the service, remove its registration, and remove the Program Files copy.
    Uninstall,
    /// Start the service and wait until it runs.
    Start,
    /// Stop the service and wait until it stops.
    Stop,
    /// Print the service state.
    Status,
}

pub fn run(command: WindowsCommand) -> ExitCode {
    match command {
        WindowsCommand::Install { kiro_source } => install_all(kiro_source),
        WindowsCommand::Uninstall => uninstall_all(),
        WindowsCommand::Service { command } => run_service(command),
        WindowsCommand::Ide {
            command: IdeCommand::Install { source },
        } => match install_ide(source) {
            Ok((count, dest)) => {
                println!("Kiro copied ({count} files) to {}.", dest.display());
                ExitCode::SUCCESS
            }
            Err(message) => {
                eprintln!("pumpkin-shell windows: {message}");
                ExitCode::from(2)
            }
        },
        WindowsCommand::ServiceHost { name, owner_sid } => {
            match service::run_host(&name, &owner_sid) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("pumpkin-shell windows: {error}");
                    ExitCode::from(2)
                }
            }
        }
    }
}

fn run_service(command: ServiceCommand) -> ExitCode {
    match command {
        ServiceCommand::Install => match install_service() {
            Ok(folder) => {
                println!(
                    "Service {SERVICE_NAME} installed from {}.",
                    folder.display()
                );
                ExitCode::SUCCESS
            }
            Err(error) => fail(&error),
        },
        ServiceCommand::Uninstall => match uninstall_service() {
            Ok(()) => {
                println!("Service {SERVICE_NAME} removed.");
                ExitCode::SUCCESS
            }
            Err(error) => fail(&error),
        },
        ServiceCommand::Start => match service::start(SERVICE_NAME) {
            Ok(()) => {
                println!("Service {SERVICE_NAME} is running.");
                ExitCode::SUCCESS
            }
            Err(error) => fail(&error),
        },
        ServiceCommand::Stop => match service::stop(SERVICE_NAME) {
            Ok(()) => {
                println!("Service {SERVICE_NAME} is stopped.");
                ExitCode::SUCCESS
            }
            Err(error) => fail(&error),
        },
        ServiceCommand::Status => match service::state(SERVICE_NAME) {
            Ok(state) => {
                println!("{SERVICE_NAME}: {}", describe(state));
                ExitCode::SUCCESS
            }
            Err(error) => fail(&error),
        },
    }
}

/// Copies this program into Program Files, then registers the service from there.
fn install_service() -> Result<PathBuf, ServiceError> {
    let program_files =
        std::env::var_os("ProgramFiles")
            .map(PathBuf::from)
            .ok_or(ServiceError::NotProtected(
                "(ProgramFiles is not set)".to_owned(),
            ))?;
    let folder = program_files.join("Pumpkin-Shell");
    let target = folder.join("pumpkin-shell.exe");
    let source = std::env::current_exe().map_err(|error| ServiceError::Api {
        context: "current_exe",
        message: error.to_string(),
    })?;
    std::fs::create_dir_all(&folder).map_err(|error| ServiceError::Api {
        context: "create the Program Files folder",
        message: error.to_string(),
    })?;
    std::fs::copy(&source, &target).map_err(|error| ServiceError::Api {
        context: "copy the program to Program Files",
        message: error.to_string(),
    })?;
    let owner = account::current_user_sid()?;
    service::install(SERVICE_NAME, &target, &owner)?;
    Ok(folder)
}

/// Copies the Kiro install folder to `%ProgramFiles%\Pumpkin-Shell\ide\kiro`. Returns the
/// number of files copied and the destination. Needs an administrator, because Program
/// Files is writable only by administrators.
fn install_ide(source: Option<PathBuf>) -> Result<(usize, PathBuf), String> {
    if !account::is_elevated().map_err(|e| e.to_string())? {
        return Err("run this from an administrator shell".to_owned());
    }
    let source = match source {
        Some(path) => path,
        None => PathBuf::from(
            std::env::var_os("LOCALAPPDATA").ok_or_else(|| "LOCALAPPDATA is not set".to_owned())?,
        )
        .join("Programs")
        .join("Kiro"),
    };
    if !source.join("Kiro.exe").is_file() {
        return Err(format!(
            "Kiro.exe was not found in {}; install Kiro or pass --source",
            source.display()
        ));
    }
    let program_files = std::env::var_os("ProgramFiles")
        .map(PathBuf::from)
        .ok_or_else(|| "ProgramFiles is not set".to_owned())?;
    let dest = program_files.join("Pumpkin-Shell").join("ide").join("kiro");
    let count =
        pks_sandbox::windows::ide::replace_ide(&source, &dest).map_err(|e| e.to_string())?;
    Ok((count, dest))
}

/// Stops the service (if running), removes it, and removes the Program Files copy.
fn uninstall_service() -> Result<(), ServiceError> {
    if matches!(service::state(SERVICE_NAME)?, ServiceState::Running) {
        service::stop(SERVICE_NAME)?;
    }
    service::uninstall(SERVICE_NAME)?;
    if let Some(program_files) = std::env::var_os("ProgramFiles") {
        let folder = PathBuf::from(program_files).join("Pumpkin-Shell");
        // The stopped service's process may still hold its file for a moment.
        for _ in 0..40 {
            if std::fs::remove_dir_all(&folder).is_ok() || !folder.exists() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(250));
        }
    }
    Ok(())
}

fn describe(state: ServiceState) -> &'static str {
    match state {
        ServiceState::Absent => "not installed",
        ServiceState::Stopped => "stopped",
        ServiceState::StartPending => "starting",
        ServiceState::Running => "running",
        ServiceState::StopPending => "stopping",
        ServiceState::Other(_) => "in another state",
    }
}

/// Sets up the account, the service and the Kiro copy, in that order. An existing account or
/// service is kept, and the Kiro copy is replaced. The first failure stops the run and names
/// the step that failed.
fn install_all(kiro_source: Option<PathBuf>) -> ExitCode {
    let steps: [(&str, Result<String, String>); 4] = [
        ("sandbox account", install_account()),
        ("service", install_service_if_missing()),
        ("link handler", install_link_handler()),
        (
            "Kiro copy",
            install_ide(kiro_source)
                .map(|(count, dest)| format!("Kiro copied ({count} files) to {}", dest.display())),
        ),
    ];
    for (step, result) in steps {
        match result {
            Ok(message) => println!("[done] {step}: {message}"),
            Err(message) => {
                eprintln!("[failed] {step}: {message}");
                eprintln!("Fix that step, then run `pumpkin-shell windows install` again.");
                return ExitCode::from(2);
            }
        }
    }
    println!("Windows sandbox is ready. Run `pumpkin-shell kiro <folder>` from a normal shell.");
    ExitCode::SUCCESS
}

/// Removes the service and its Kiro copy, then the account. Every step is tried, and the
/// failures are listed together.
fn uninstall_all() -> ExitCode {
    let mut problems = Vec::new();
    match service::state(SERVICE_NAME) {
        Ok(ServiceState::Absent) => println!("[skipped] service: not installed"),
        Ok(_) => match uninstall_service() {
            Ok(()) => println!("[done] service: removed, with its Kiro copy"),
            Err(error) => problems.push(format!("service: {error}")),
        },
        Err(error) => problems.push(format!("service: could not read its state: {error}")),
    }
    match account::lookup_account_sid(SANDBOX_ACCOUNT) {
        Ok(None) => println!("[skipped] sandbox account: not installed"),
        Ok(Some(_)) => match account::remove(SANDBOX_ACCOUNT) {
            Ok(()) => println!("[done] sandbox account: removed"),
            Err(error) => problems.push(format!("sandbox account: {error}")),
        },
        Err(error) => problems.push(format!("sandbox account: {error}")),
    }
    if problems.is_empty() {
        ExitCode::SUCCESS
    } else {
        for problem in &problems {
            eprintln!("[failed] {problem}");
        }
        ExitCode::from(2)
    }
}

/// Creates the sandbox account, or accepts one that Pumpkin-Shell created before (it has a
/// stored password). An account with another origin is never touched.
fn install_account() -> Result<String, String> {
    let exists = account::lookup_account_sid(SANDBOX_ACCOUNT)
        .map_err(|error| error.to_string())?
        .is_some();
    if !exists {
        account::create(SANDBOX_ACCOUNT).map_err(|error| error.to_string())?;
        // The first logon creates the profile folder, which the launcher needs. Windows
        // allows loading a profile only for an administrator, so it is done here.
        let password = account::stored_password(SANDBOX_ACCOUNT)
            .map_err(|error| error.to_string())?
            .ok_or_else(|| "the new account has no stored password".to_owned())?;
        pks_sandbox::windows::autostart::ensure_profile(SANDBOX_ACCOUNT, &password)
            .map_err(|error| format!("cannot create the profile folder: {error}"))?;
        return Ok(format!("{SANDBOX_ACCOUNT} created"));
    }
    match account::stored_password(SANDBOX_ACCOUNT) {
        // An account made by an older install may never have logged on, so its profile
        // folder may be missing. Creating it is safe to repeat.
        Ok(Some(password)) => {
            pks_sandbox::windows::autostart::ensure_profile(SANDBOX_ACCOUNT, &password)
                .map_err(|error| format!("cannot create the profile folder: {error}"))?;
            Ok(format!("{SANDBOX_ACCOUNT} already installed"))
        }
        Ok(None) => Err(format!(
            "{SANDBOX_ACCOUNT} exists but was not created by Pumpkin-Shell; nothing was changed"
        )),
        Err(error) => Err(error.to_string()),
    }
}

/// Copies this program to `%ProgramFiles%\Pumpkin-Shell\broker` and points the sandbox
/// account's `http` and `https` links at that copy (Phase 17a.1d). The sandboxed IDE's link
/// requests then reach the host through `pumpkin-shell broker-open`. The copy is replaced on
/// every run, so an update is picked up.
fn install_link_handler() -> Result<String, String> {
    let source = std::env::current_exe().map_err(|e| format!("cannot find this program: {e}"))?;
    let program_files = std::env::var_os("ProgramFiles")
        .map(PathBuf::from)
        .ok_or_else(|| "ProgramFiles is not set".to_owned())?;
    let folder = program_files.join("Pumpkin-Shell").join("broker");
    std::fs::create_dir_all(&folder)
        .map_err(|e| format!("cannot create {}: {e}", folder.display()))?;
    let target = folder.join("pumpkin-shell.exe");
    std::fs::copy(&source, &target)
        .map_err(|e| format!("cannot copy to {}: {e}", target.display()))?;
    let command = format!("\"{}\" broker-open \"%1\"", target.display());
    let password = account::stored_password(SANDBOX_ACCOUNT)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "no password is stored for the sandbox account".to_owned())?;
    let sid = account::account_sid_text(SANDBOX_ACCOUNT).map_err(|e| e.to_string())?;
    pks_sandbox::windows::autostart::set_link_handlers(SANDBOX_ACCOUNT, &password, &sid, &command)
        .map_err(|e| e.to_string())?;
    Ok(format!("http and https open through {}", target.display()))
}

fn install_service_if_missing() -> Result<String, String> {
    match service::state(SERVICE_NAME).map_err(|error| error.to_string())? {
        ServiceState::Absent => {
            install_service().map_err(|error| error.to_string())?;
            Ok(format!("{SERVICE_NAME} installed (manual start)"))
        }
        _ => Ok(format!("{SERVICE_NAME} already installed")),
    }
}

fn fail(error: &dyn std::fmt::Display) -> ExitCode {
    eprintln!("pumpkin-shell windows: {error}");
    ExitCode::from(2)
}
