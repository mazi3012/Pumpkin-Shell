//! `pumpkin-shell windows`: create or remove the Windows sandbox account (Phase 16a).
//! Both commands need an administrator PowerShell or Command Prompt.

use std::process::ExitCode;

use clap::Subcommand;
use pks_sandbox::windows::account::{self, AccountError, SANDBOX_ACCOUNT};

#[derive(Subcommand)]
pub enum WindowsCommand {
    /// Create the sandbox account, add it to Users, and store its password.
    Install,
    /// Remove the sandbox account and its stored password. Only accounts this command created are removed.
    Uninstall,
}

pub fn run(command: WindowsCommand) -> ExitCode {
    match command {
        WindowsCommand::Install => report(account::create(SANDBOX_ACCOUNT), "created"),
        WindowsCommand::Uninstall => report(account::remove(SANDBOX_ACCOUNT), "removed"),
    }
}

fn report(result: Result<(), AccountError>, done: &str) -> ExitCode {
    match result {
        Ok(()) => {
            println!("Sandbox account {SANDBOX_ACCOUNT} {done}.");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("pumpkin-shell windows: {error}");
            ExitCode::from(2)
        }
    }
}
