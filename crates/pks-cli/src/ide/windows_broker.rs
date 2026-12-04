//! The host side of the Windows brokers (PRD §6.2, Phase 17a.1c-e). The sandbox asks over the
//! broker pipe, the user answers in a Windows dialog (Yes or No, No by default), and an
//! allowed link opens in the user's browser.
//!
//! Only links can be opened for now. Copying a link and approving a `git push` come later
//! (17a.3). Until then both are refused on Windows, and the reply says so.
//!
//! The dialog waits until it is answered. There is no timeout yet (see PHASES 17a notes).

use std::process::Command;

use pks_sandbox::broker::{Decision, Handler, Request};

/// The request line for opening a link. The host checks it again.
#[must_use]
pub fn open_line(url: &str) -> String {
    format!("open\t{url}")
}

/// The command that opens `url` in the user's default browser. The URL is one argument of
/// the program, never part of a shell command line.
#[must_use]
pub fn open_command(url: &str) -> Command {
    let mut command = Command::new("rundll32.exe");
    command.arg("url.dll,FileProtocolHandler").arg(url);
    command
}

/// The sandbox side: what the sandbox's link handler runs (`pumpkin-shell broker-open URL`).
/// It sends the link to the host and exits 0 only when the host opened it.
pub fn sandbox_open(url: &str) -> std::process::ExitCode {
    match pks_sandbox::windows::broker::request(
        pks_sandbox::windows::broker::PIPE_NAME,
        &open_line(url),
    ) {
        Ok(reply) if reply.starts_with("ok\t") => std::process::ExitCode::SUCCESS,
        Ok(reply) => {
            eprintln!("broker-open: the host did not open the link: {reply}");
            std::process::ExitCode::from(1)
        }
        Err(error) => {
            eprintln!("broker-open: the host is not reachable: {error}");
            std::process::ExitCode::from(1)
        }
    }
}

/// The host's answers. Each question is a Windows dialog.
pub struct ConsoleHost;

impl Handler for ConsoleHost {
    fn approve(&self, request: &Request) -> Decision {
        match request {
            Request::Open { url } => {
                let question = format!(
                    "The sandboxed IDE asks to open this link in your browser:\n\n{url}\n\nAllow?"
                );
                if pks_sandbox::windows::broker::ask_allow(&question) {
                    Decision::Allow
                } else {
                    Decision::Deny
                }
            }
            // Not on Windows yet (17a.3). The answer is no, without asking.
            Request::Push { .. } | Request::Refused { .. } => Decision::Deny,
        }
    }

    fn copy_url(&self, _: &str) -> Result<(), String> {
        Err("copying links is not available on Windows yet".to_owned())
    }

    fn warn(&self, message: &str) {
        eprintln!("broker: refused a sandbox request: {message}");
    }

    fn open_url(&self, url: &str) -> Result<(), String> {
        let status = open_command(url)
            .status()
            .map_err(|e| format!("cannot start the browser: {e}"))?;
        if status.success() {
            Ok(())
        } else {
            Err("the browser did not open the link".to_owned())
        }
    }

    fn push(&self, _: &str, _: &str) -> Result<(), String> {
        Err("git push approval is not available on Windows yet".to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_open_request_is_one_tab_separated_line() {
        assert_eq!(
            open_line("https://a.example/x"),
            "open\thttps://a.example/x"
        );
    }

    #[test]
    fn the_link_is_one_argument_and_never_a_shell_line() {
        let url = "https://a.example/?x=1&y=2";
        let command = open_command(url);
        assert_eq!(command.get_program(), "rundll32.exe");
        let args: Vec<String> = command
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            args,
            vec!["url.dll,FileProtocolHandler".to_owned(), url.to_owned()]
        );
    }

    #[test]
    fn a_push_is_denied_without_asking() {
        let request = Request::Push {
            remote: "origin".to_owned(),
            branch: "main".to_owned(),
        };
        assert_eq!(ConsoleHost.approve(&request), Decision::Deny);
    }
}
