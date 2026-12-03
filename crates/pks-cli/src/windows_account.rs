//! `pumpkin-shell windows`: the sandbox account and the Pumpkin-Shell service
//! (Phase 16a). Install, uninstall, and service changes need an administrator
//! PowerShell or Command Prompt.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Subcommand;
use pks_sandbox::windows::account::{self, AccountError, SANDBOX_ACCOUNT};
use pks_sandbox::windows::service::{self, SERVICE_NAME, ServiceError, ServiceState};

#[derive(Subcommand)]
pub enum WindowsCommand {
    /// Create the sandbox account, add it to Users, and store its password.
    Install,
    /// Remove the sandbox account and its stored password. Only accounts this command created are removed.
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
        WindowsCommand::Install => report(account::create(SANDBOX_ACCOUNT), "created"),
        WindowsCommand::Uninstall => report(account::remove(SANDBOX_ACCOUNT), "removed"),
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

fn report(result: Result<(), AccountError>, done: &str) -> ExitCode {
    match result {
        Ok(()) => {
            println!("Sandbox account {SANDBOX_ACCOUNT} {done}.");
            ExitCode::SUCCESS
        }
        Err(error) => fail(&error),
    }
}

fn fail(error: &dyn std::fmt::Display) -> ExitCode {
    eprintln!("pumpkin-shell windows: {error}");
    ExitCode::from(2)
}
