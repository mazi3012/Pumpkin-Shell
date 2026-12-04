//! The host side of the Windows brokers (PRD §6.2, Phase 17a.1c). The sandbox asks over the
//! broker pipe, the user answers in the terminal that runs `kiro`, and an allowed link
//! opens in the user's browser.
//!
//! Only links can be opened for now. Copying a link and approving a `git push` come later
//! (17a.3). Until then both are refused on Windows, and the reply says so.
//!
//! The question waits until it is answered. There is no timeout yet (see PHASES 17a notes).

use std::io::{self, BufRead, Write};
use std::process::Command;

use pks_sandbox::broker::{Decision, Handler, Request};

/// Whether an answer allows. Only `y` or `yes` (any case, spaces ignored) allows. Anything
/// else denies, including an empty line.
#[must_use]
pub fn is_yes(answer: &str) -> bool {
    matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

/// The command that opens `url` in the user's default browser. The URL is one argument of
/// the program, never part of a shell command line.
#[must_use]
pub fn open_command(url: &str) -> Command {
    let mut command = Command::new("rundll32.exe");
    command.arg("url.dll,FileProtocolHandler").arg(url);
    command
}

/// Asks the question on the terminal and reads the answer. End of input denies.
fn ask(question: &str) -> bool {
    eprint!("{question}");
    let _ = io::stderr().flush();
    let mut answer = String::new();
    match io::stdin().lock().read_line(&mut answer) {
        Ok(0) | Err(_) => false,
        Ok(_) => is_yes(&answer),
    }
}

/// The host's answers, on the terminal that runs `kiro`.
pub struct ConsoleHost;

impl Handler for ConsoleHost {
    fn approve(&self, request: &Request) -> Decision {
        match request {
            Request::Open { url } => {
                if ask(&format!(
                    "\nThe sandboxed IDE asks to open this link in your browser:\n  {url}\nAllow? [y/N] "
                )) {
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
    fn only_a_yes_allows() {
        for yes in ["y", "Y", "yes", " YES \n", "Yes"] {
            assert!(is_yes(yes), "{yes:?} should allow");
        }
        for no in ["", "n", "no", "yess", "y es", "\n", "sure"] {
            assert!(!is_yes(no), "{no:?} should deny");
        }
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
