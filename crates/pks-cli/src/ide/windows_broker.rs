//! The host side of the Windows brokers (PRD §6.2, Phase 17a.1c-e). The sandbox asks over the
//! broker pipe, the user answers in a Windows dialog (Yes or No, No by default), and an
//! allowed link opens in the user's browser. Every decision is written to the session log.
//!
//! Only links can be opened for now. Copying a link and approving a `git push` come later
//! (17a.3). Until then both are refused on Windows, and the reply says so.
//!
//! The dialog waits until it is answered. There is no timeout yet (see PHASES 17a notes).

use std::process::Command;
use std::sync::Arc;

use pks_sandbox::broker::{Decision, Handler, Request};

/// Writes one log entry: rule, target and verdict. Never the page's full URL or any other text
/// the sandbox sent beyond these fields. The Linux broker writes the same shape.
pub type Record = Arc<dyn Fn(&str, &str, &str) + Send + Sync>;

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

/// The host's answers. Each question is a Windows dialog, and each answer is logged.
pub struct ConsoleHost {
    record: Record,
}

impl ConsoleHost {
    /// A host that writes its decisions through `record`.
    #[must_use]
    pub fn new(record: Record) -> Self {
        Self { record }
    }
}

impl Handler for ConsoleHost {
    fn approve(&self, request: &Request) -> Decision {
        match request {
            Request::Open { url } => {
                let question = format!(
                    "The sandboxed IDE asks to open this link in your browser:\n\n{url}\n\nAllow?"
                );
                let decision = if pks_sandbox::windows::broker::ask_allow(&question) {
                    Decision::Allow
                } else {
                    Decision::Deny
                };
                let verdict = match decision {
                    Decision::Allow => "allow",
                    Decision::CopyOnly | Decision::Deny => "deny",
                };
                (self.record)("BROKER-OPEN", &origin_of(url), verdict);
                decision
            }
            // Not on Windows yet (17a.3). The answer is no, without asking.
            Request::Push { remote, branch } => {
                (self.record)("BROKER-PUSH", &format!("{remote} {branch}"), "deny");
                Decision::Deny
            }
            Request::Refused { .. } => Decision::Deny,
        }
    }

    fn copy_url(&self, _: &str) -> Result<(), String> {
        Err("copying links is not available on Windows yet".to_owned())
    }

    fn warn(&self, message: &str) {
        (self.record)("BROKER-REFUSED", "sandbox request", "blocked");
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

/// The scheme and host of a URL, without its path or query, which can carry login state.
/// This is the Linux broker's rule. It is copied here because that module is Linux only.
fn origin_of(url: &str) -> String {
    let (scheme, rest) = url.split_once("://").unwrap_or(("", url));
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    format!("{scheme}://{host}")
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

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
        let host = ConsoleHost::new(Arc::new(|_: &str, _: &str, _: &str| {}));
        assert_eq!(host.approve(&request), Decision::Deny);
    }

    #[test]
    fn a_push_is_logged_as_denied_with_the_remote_and_the_branch() {
        let logged = Arc::new(Mutex::new(Vec::<String>::new()));
        let sink = Arc::clone(&logged);
        let record: Record = Arc::new(move |rule: &str, target: &str, verdict: &str| {
            if let Ok(mut list) = sink.lock() {
                list.push(format!("{rule} {target} {verdict}"));
            }
        });
        let request = Request::Push {
            remote: "origin".to_owned(),
            branch: "main".to_owned(),
        };
        assert_eq!(ConsoleHost::new(record).approve(&request), Decision::Deny);
        let entries = logged.lock().map(|list| list.clone()).unwrap_or_default();
        assert_eq!(entries, vec!["BROKER-PUSH origin main deny".to_owned()]);
    }

    #[test]
    fn a_link_is_logged_by_its_origin_only() {
        assert_eq!(
            origin_of("https://app.example/x?code=1#frag"),
            "https://app.example"
        );
    }
}
