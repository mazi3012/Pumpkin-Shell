//! The broker protocol (PRD §6, Phases 12 and 17a). The sandbox asks for an
//! action, and the host decides whether to perform it. This module has no
//! platform code: the Linux socket and the Windows named pipe both carry the
//! same lines (see `linux::broker` and `windows::broker`).
//!
//! Wire format: one request line per connection, fields separated by tabs.
//! - `open<TAB><url>`
//! - `push<TAB><remote><TAB><branch>`
//! - `refuse<TAB><message>`
//!
//! The reply is one line: `ok<TAB><detail>`, `denied<TAB><detail>` or
//! `error<TAB><detail>`. Every field is checked here before anything is
//! shown to the user or passed to a program.

/// Longest URL accepted.
const MAX_URL: usize = 2048;
/// Longest refusal message accepted.
const MAX_MESSAGE: usize = 300;

/// A validated request from the sandbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// Open this URL in the host's browser.
    Open { url: String },
    /// Push `branch` to `remote` from the repo, on the host.
    Push { remote: String, branch: String },
    /// The sandbox refused a command it was asked to run (for example a
    /// forced push). The host shows a warning; nothing is performed.
    Refused { message: String },
}

/// The user's answer to a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// Perform the action (open the page, push the branch).
    Allow,
    /// Copy the link to the host's clipboard instead of opening it. Only
    /// offered for `open`.
    CopyOnly,
    /// Do nothing.
    Deny,
}

/// What the host does with a request. The CLI implements this with a real
/// prompt and real programs; tests implement it with fakes.
pub trait Handler {
    /// Asks the user.
    fn approve(&self, request: &Request) -> Decision;
    /// Copies the URL to the host's clipboard.
    fn copy_url(&self, url: &str) -> Result<(), String>;
    /// Shows a warning about a refused request.
    fn warn(&self, message: &str);
    /// Opens the URL in the host's browser.
    fn open_url(&self, url: &str) -> Result<(), String>;
    /// Pushes the branch to the remote in the repo.
    fn push(&self, remote: &str, branch: &str) -> Result<(), String>;
}

/// Parses and checks one request line (without its newline).
///
/// # Errors
/// Returns the reason when the line is not a request or a field fails its
/// check.
pub fn parse(line: &str) -> Result<Request, String> {
    let mut fields = line.split('\t');
    match fields.next() {
        Some("open") => {
            let url = fields.next().ok_or("open needs a URL")?;
            if fields.next().is_some() {
                return Err("open takes one field".to_owned());
            }
            check_url(url)?;
            Ok(Request::Open {
                url: url.to_owned(),
            })
        }
        Some("push") => {
            let remote = fields.next().ok_or("push needs a remote")?;
            let branch = fields.next().ok_or("push needs a branch")?;
            if fields.next().is_some() {
                return Err("push takes two fields".to_owned());
            }
            check_name("remote", remote, 64, false)?;
            check_name("branch", branch, 200, true)?;
            Ok(Request::Push {
                remote: remote.to_owned(),
                branch: branch.to_owned(),
            })
        }
        Some("refuse") => {
            let message = line.strip_prefix("refuse\t").unwrap_or("");
            if message.is_empty() || message.len() > MAX_MESSAGE {
                return Err("the refusal message is empty or too long".to_owned());
            }
            if !message.bytes().all(|b| b.is_ascii_graphic() || b == b' ') {
                return Err("the refusal message has control characters".to_owned());
            }
            Ok(Request::Refused {
                message: message.to_owned(),
            })
        }
        Some(other) => Err(format!("unknown request {other:?}")),
        None => Err("empty request".to_owned()),
    }
}

/// Only web addresses. `file:`, `javascript:` and anything with a space,
/// tab or control character are refused.
fn check_url(url: &str) -> Result<(), String> {
    if url.len() > MAX_URL {
        return Err(format!("the URL is longer than {MAX_URL} bytes"));
    }
    if !(url.starts_with("https://") || url.starts_with("http://")) {
        return Err("only http and https URLs can be opened".to_owned());
    }
    if !url.bytes().all(|b| b.is_ascii_graphic()) {
        return Err("the URL contains a space or a control character".to_owned());
    }
    Ok(())
}

/// A remote or branch name: letters, digits and `-_./`, never starting with
/// `-` (which a program would read as an option) and never containing `..`.
fn check_name(what: &str, name: &str, max: usize, allow_slash: bool) -> Result<(), String> {
    if name.is_empty() || name.len() > max {
        return Err(format!("the {what} name must be 1 to {max} characters"));
    }
    if name.starts_with('-') || name.contains("..") {
        return Err(format!("the {what} name {name:?} is not allowed"));
    }
    let ok = name.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || b == b'-'
            || b == b'_'
            || b == b'.'
            || (allow_slash && b == b'/')
    });
    if !ok {
        return Err(format!(
            "the {what} name {name:?} has characters that are not allowed"
        ));
    }
    Ok(())
}

/// Handles one request line and returns the reply line (without newline).
#[must_use]
pub fn respond(line: &str, handler: &dyn Handler) -> String {
    let request = match parse(line) {
        Ok(request) => request,
        Err(reason) => return format!("error\t{reason}"),
    };
    if let Request::Refused { message } = &request {
        handler.warn(message);
        return "denied\tblocked".to_owned();
    }
    let (result, done) = match (handler.approve(&request), &request) {
        (Decision::Deny, _) | (Decision::CopyOnly, Request::Push { .. }) => {
            return "denied\tthe user did not approve it".to_owned();
        }
        (Decision::CopyOnly, Request::Open { url }) => (handler.copy_url(url), "copied"),
        (Decision::Allow, Request::Open { url }) => (handler.open_url(url), "done"),
        (Decision::Allow, Request::Push { remote, branch }) => {
            (handler.push(remote, branch), "done")
        }
        (_, Request::Refused { .. }) => unreachable!("refusals are answered above"),
    };
    match result {
        Ok(()) => format!("ok\t{done}"),
        Err(reason) => format!("error\t{reason}"),
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use std::cell::RefCell;

    use super::{Decision, Handler, Request};

    /// Records what the host was asked to do.
    pub(crate) struct Fake {
        pub(crate) allow: bool,
        pub(crate) calls: RefCell<Vec<String>>,
    }

    impl Fake {
        pub(crate) fn new(allow: bool) -> Self {
            Self {
                allow,
                calls: RefCell::new(Vec::new()),
            }
        }
    }

    impl Handler for Fake {
        fn approve(&self, request: &Request) -> Decision {
            self.calls.borrow_mut().push(format!("approve {request:?}"));
            if self.allow {
                Decision::Allow
            } else {
                Decision::Deny
            }
        }
        fn copy_url(&self, url: &str) -> Result<(), String> {
            self.calls.borrow_mut().push(format!("copy {url}"));
            Ok(())
        }
        fn warn(&self, message: &str) {
            self.calls.borrow_mut().push(format!("warn {message}"));
        }
        fn open_url(&self, url: &str) -> Result<(), String> {
            self.calls.borrow_mut().push(format!("open {url}"));
            Ok(())
        }
        fn push(&self, remote: &str, branch: &str) -> Result<(), String> {
            self.calls
                .borrow_mut()
                .push(format!("push {remote} {branch}"));
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::Fake;
    use super::*;

    #[test]
    fn valid_open_and_push_requests_are_parsed() {
        assert_eq!(
            parse("open\thttps://accounts.example.com/oauth?x=1"),
            Ok(Request::Open {
                url: "https://accounts.example.com/oauth?x=1".to_owned()
            })
        );
        assert_eq!(
            parse("push\torigin\tfeature/login-1"),
            Ok(Request::Push {
                remote: "origin".to_owned(),
                branch: "feature/login-1".to_owned()
            })
        );
    }

    #[test]
    fn urls_that_are_not_web_addresses_or_contain_spaces_are_refused() {
        for bad in [
            "open\tfile:///etc/passwd",
            "open\tjavascript:alert(1)",
            "open\thttps://a.example/ with space",
            "open\thttps://a.example/\u{7}",
            "open\t",
            "open\thttps://a.example\textra",
        ] {
            assert!(parse(bad).is_err(), "accepted {bad:?}");
        }
        let long = format!("open\thttps://a.example/{}", "x".repeat(MAX_URL));
        assert!(parse(&long).is_err());
    }

    #[test]
    fn remote_and_branch_names_cannot_become_options_or_paths() {
        for bad in [
            "push\t-o\tmain",
            "push\torigin\t--force",
            "push\torigin\t../secret",
            "push\torigin\ta b",
            "push\t\tmain",
            "push\torigin\t",
            "push\torigin\tmain\textra",
            "pull\torigin\tmain",
            "",
        ] {
            assert!(parse(bad).is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn a_denied_request_performs_nothing() {
        let fake = Fake::new(false);
        let reply = respond("open\thttps://a.example/", &fake);
        assert!(reply.starts_with("denied"), "{reply}");
        assert_eq!(fake.calls.borrow().len(), 1, "only the question was asked");
    }

    #[test]
    fn an_approved_open_and_push_are_performed_once() {
        let fake = Fake::new(true);
        assert_eq!(
            respond("open\thttps://a.example/", &fake),
            "ok\tdone".to_owned()
        );
        assert_eq!(respond("push\torigin\tmain", &fake), "ok\tdone".to_owned());
        let calls = fake.calls.borrow();
        assert!(
            calls.contains(&"open https://a.example/".to_owned()),
            "{calls:?}"
        );
        assert!(calls.contains(&"push origin main".to_owned()), "{calls:?}");
    }

    #[test]
    fn a_refused_line_is_answered_without_asking_the_user() {
        let fake = Fake::new(true);
        assert!(respond("open\tfile:///x", &fake).starts_with("error"));
        assert!(fake.calls.borrow().is_empty());
    }
}
