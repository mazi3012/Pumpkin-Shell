//! `pumpkin-shell kiro .` on Windows (PRD §6.2, Phase 16b).
//!
//! The IDE runs as the separate local account `pks-sandbox`, from a copy under
//! `C:\Program Files`. This process, which runs as the user, does the work that needs the
//! user's own session; the Pumpkin-Shell service does the work that needs more rights.
//!
//! In order: check everything that can be checked before anything changes; make the
//! session (snapshot, signed log); start the egress proxy and the package mirror on
//! loopback; ask the service for the network filters and for access to the repo; give the
//! account the desktop; start Kiro in a kill-on-close Job Object; wait; and then undo all
//! of it in every case, including after an error.
//!
//! Not on Windows yet: staged writes and review of protected paths (they are write-denied
//! instead), the brokers (URL open, OAuth callback, git push approval), the decoy
//! credentials and their watch, the exec and connect monitor, pause on a CRITICAL finding,
//! and published ports. The README says so.

use std::collections::BTreeSet;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use pks_core::keys;
use pks_core::log::{Logger, new_session_id};
use pks_core::paths::{self, process_env};
use pks_sandbox::windows::launch::{self, Launch};
use pks_sandbox::windows::network::{MIRROR_PORT, PROXY_PORT};
use pks_sandbox::windows::pipe::{self, Secret};
use pks_sandbox::windows::{account, console, desktop};

use super::{EXIT_SETUP, Ide, emit, mirror_recorder, now_ms, unix_seconds, verdict_of};

/// The autostart entries Windows writes into the sandbox profile on its first use. The cleanup
/// removes them, but reports them as a NOTICE (WIN-DEFAULT) instead of a HIGH finding.
const WINDOWS_DEFAULT_ENTRIES: [&str; 2] = [
    r"Software\Microsoft\Windows\CurrentVersion\Run value OneDriveSetup",
    r"Software\Microsoft\Windows\CurrentVersion\RunOnce value WAB Migrate",
];
use crate::banner;

/// Where the sandboxed Kiro lives, under Program Files (made by `windows ide install`).
const KIRO_FOLDER: [&str; 3] = ["Pumpkin-Shell", "ide", "kiro"];
const KIRO_PROGRAM: &str = "Kiro.exe";
/// Hosts that bypass the proxy (loopback only). Same value as the Linux sandbox.
const NO_PROXY_VALUE: &str = "localhost,127.0.0.1,::1";
/// Socket timeout for pip and uv, in seconds. Same value as the Linux sandbox.
const MIRROR_TIMEOUT_SECS: &str = "120";
/// Kiro's settings for the sandboxed copy. Updates are off, so the sandbox runs the installed
/// copy and does not download a new one (PRD section 9). The window title shows that the
/// window is sandboxed.
const KIRO_SETTINGS: &str = "{
  \"update.mode\": \"none\",
  \"window.title\": \"[Pumpkin-Shell sandbox] ${rootName} - ${appName}\"
}
";

/// Runs Kiro on `repo` as the sandbox account. Returns Kiro's exit code, or 2 when the
/// session could not start (Kiro is not started in that case).
pub fn run(
    ide: Ide,
    repo: &Path,
    publish: &[u16],
    _prompt: bool,
    dashboard: Option<u16>,
) -> ExitCode {
    // The dashboard is a read-only page on loopback (PRD FR-DASH). `None` means --no-dashboard.
    let dashboard_row = match dashboard {
        None => banner::Row {
            mark: "○",
            label: "Dashboard",
            value: "off (--no-dashboard)".to_owned(),
        },
        Some(port) => match crate::dashboard::start_in_background(port) {
            Ok(bound) => banner::Row {
                mark: "●",
                label: "Dashboard",
                value: format!("http://127.0.0.1:{bound}/"),
            },
            Err(message) => banner::Row {
                mark: "!",
                label: "Dashboard",
                value: format!("{message}. Use pumpkin-shell dashboard --port 9000"),
            },
        },
    };
    let setup = |message: String| {
        eprintln!("ide: {message}");
        ExitCode::from(EXIT_SETUP)
    };
    if !matches!(ide, Ide::Kiro) {
        return setup("only Kiro runs in the Windows sandbox".to_owned());
    }
    if !publish.is_empty() {
        return setup("--publish is not available on Windows yet".to_owned());
    }
    let (Some(config), Some(data)) = (
        paths::config_dir(&process_env),
        paths::data_dir(&process_env),
    ) else {
        return setup("cannot find the config and data directories".to_owned());
    };
    // Check the repo before creating anything on disk, so a typo leaves nothing behind.
    if !repo.is_dir() {
        return setup(format!("{} is not a directory", repo.display()));
    }
    let repo = match std::fs::canonicalize(repo) {
        Ok(path) => plain(&path),
        Err(error) => return setup(format!("cannot resolve {}: {error}", repo.display())),
    };
    let policy = match pks_core::policy::read_user_policy(&config) {
        Ok(found) => found.unwrap_or_else(pks_core::policy::empty_user_policy),
        Err(error) => return setup(format!("your policy is not valid: {error}")),
    };
    let mut effective = pks_core::policy::Effective::from_user(&policy);
    match pks_core::profile::kiro_allow() {
        Ok(hosts) => effective.allow.extend(hosts),
        Err(error) => return setup(format!("the built-in Kiro profile is broken: {error}")),
    }
    let program = match kiro_program() {
        Ok(path) => path,
        Err(message) => return setup(message),
    };
    let sandbox_sid = match account::lookup_account_sid(account::SANDBOX_ACCOUNT) {
        Ok(Some(sid)) => sid,
        Ok(None) => {
            return setup(
                "the sandbox account is not installed; run `pumpkin-shell windows install` \
                 in an administrator shell"
                    .to_owned(),
            );
        }
        Err(error) => return setup(format!("cannot look up the sandbox account: {error}")),
    };
    // The service holds the password. Asking first also shows whether the service runs.
    let password = match pipe::fetch_password() {
        Ok(secret) => secret,
        Err(error) => {
            return setup(format!(
                "cannot reach the Pumpkin-Shell service ({error}); start it with \
                 `pumpkin-shell windows service start` in an administrator shell"
            ));
        }
    };

    let user_data = match prepare_user_data(&data) {
        Ok(path) => path,
        Err(message) => return setup(message),
    };
    let session = match Session::start(&data, &effective, &repo) {
        Ok(session) => session,
        Err(message) => return setup(message),
    };
    eprintln!(
        "ide: starting Kiro on {} as {} (session {})",
        repo.display(),
        account::SANDBOX_ACCOUNT,
        session.id
    );
    if let Err(message) = console::install() {
        eprintln!("ide: {message}; closing this window will not clean up the session");
    }
    banner::show(
        env!("CARGO_PKG_VERSION"),
        &[
            banner::Row {
                mark: "●",
                label: "Sandbox",
                value: format!("on: Windows account {}", account::SANDBOX_ACCOUNT),
            },
            banner::Row {
                mark: "●",
                label: "Repo",
                value: repo.display().to_string(),
            },
            banner::Row {
                mark: "●",
                label: "Network",
                value: format!("proxy 127.0.0.1:{PROXY_PORT}, mirror 127.0.0.1:{MIRROR_PORT}"),
            },
            dashboard_row,
            banner::Row {
                mark: "○",
                label: "Not yet",
                value: "staged writes, brokers, monitor, decoys".to_owned(),
            },
        ],
    );
    let mut service = ServiceSession::new(vec![repo.clone(), user_data.clone()], sandbox_sid);
    let started = service
        .begin()
        .and_then(|()| start_kiro(&program, &repo, &user_data, &password));
    let exit = match started {
        Ok(running) => {
            let code = wait_for_exit(&running);
            // Dropping the handle closes the job, which ends Kiro and anything it started in it.
            drop(running);
            Ok(code.unwrap_or(STOPPED_EXIT_CODE))
        }
        Err(message) => Err(message),
    };
    // Undo everything, in every case. Failures are reported; they do not change Kiro's exit code.
    for problem in service.end() {
        eprintln!("ide: cleanup: {problem}");
    }
    for item in &service.removed {
        session.report(&persistence_finding(item), "alert");
    }
    session.check_workspace(&repo);
    session.close();
    console::cleanup_finished();
    console::uninstall();
    match exit {
        Ok(code) => ExitCode::from(u8::try_from(code.min(255)).unwrap_or(1)),
        Err(message) => setup(message),
    }
}

/// The path without the `\\?\` prefix that `canonicalize` adds.
fn plain(path: &Path) -> PathBuf {
    let text = path.display().to_string();
    PathBuf::from(text.strip_prefix(r"\\?\").unwrap_or(&text))
}

/// `C:\Program Files\Pumpkin-Shell\ide\kiro\Kiro.exe`, which must exist.
fn kiro_program() -> Result<PathBuf, String> {
    let program_files = process_env("ProgramFiles")
        .map(PathBuf::from)
        .ok_or_else(|| "ProgramFiles is not set".to_owned())?;
    let mut path = program_files;
    for part in KIRO_FOLDER {
        path.push(part);
    }
    path.push(KIRO_PROGRAM);
    if path.is_file() {
        Ok(path)
    } else {
        Err(format!(
            "{} was not found; copy Kiro there with `pumpkin-shell windows ide install` \
             in an administrator shell",
            path.display()
        ))
    }
}

/// Makes Kiro's settings folder under `data` and writes the settings into it. Kiro's
/// sign-in and history live in this folder, so they are kept across sessions.
fn prepare_user_data(data: &Path) -> Result<PathBuf, String> {
    let folder = data.join("kiro-user-data");
    let user = folder.join("User");
    std::fs::create_dir_all(&user).map_err(|e| format!("cannot create {}: {e}", user.display()))?;
    let settings = user.join("settings.json");
    std::fs::write(&settings, KIRO_SETTINGS)
        .map_err(|e| format!("cannot write {}: {e}", settings.display()))?;
    Ok(folder)
}

/// Starts Kiro as the sandbox account, with the proxy and the mirror in its environment.
fn start_kiro(
    program: &Path,
    repo: &Path,
    user_data: &Path,
    password: &Secret,
) -> Result<launch::Sandboxed, String> {
    let proxy = format!("http://127.0.0.1:{PROXY_PORT}");
    let mirror = format!("http://127.0.0.1:{MIRROR_PORT}");
    let npm = format!("{mirror}/npm/");
    let pypi = format!("{mirror}/pypi/simple/");
    let mut env: Vec<(String, String)> = Vec::new();
    // Lowercase and uppercase are both set, as tools differ (same list as the Linux sandbox).
    for name in [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "http_proxy",
        "https_proxy",
        "NO_PROXY",
        "no_proxy",
    ] {
        let value = if name.to_ascii_lowercase().starts_with("no_proxy") {
            NO_PROXY_VALUE
        } else {
            proxy.as_str()
        };
        env.push((name.to_owned(), value.to_owned()));
    }
    for (name, value) in [
        ("npm_config_registry", npm.as_str()),
        ("PNPM_CONFIG_REGISTRY", npm.as_str()),
        ("npm_config_ignore_scripts", "true"),
        ("PIP_INDEX_URL", pypi.as_str()),
        ("UV_DEFAULT_INDEX", pypi.as_str()),
        ("PIP_TIMEOUT", MIRROR_TIMEOUT_SECS),
        ("UV_HTTP_TIMEOUT", MIRROR_TIMEOUT_SECS),
    ] {
        env.push((name.to_owned(), value.to_owned()));
    }
    // Git for Windows reports "dubious ownership" for a repo owned by another account.
    // The setting goes in through the environment, so no file of the account is changed.
    env.push(("GIT_CONFIG_COUNT".to_owned(), "1".to_owned()));
    env.push(("GIT_CONFIG_KEY_0".to_owned(), "safe.directory".to_owned()));
    env.push(("GIT_CONFIG_VALUE_0".to_owned(), repo.display().to_string()));

    // Chromium on Windows takes its proxy from the system settings, not from the variables.
    let args = vec![
        format!("--proxy-server={proxy}"),
        format!("--user-data-dir={}", user_data.display()),
        repo.display().to_string(),
    ];
    let directory = program.parent().unwrap_or(program);
    launch::start(&Launch {
        account: account::SANDBOX_ACCOUNT,
        password: password.expose(),
        program,
        args: &args,
        directory,
        env: &env,
    })
    .map_err(|error| format!("cannot start Kiro as {}: {error}", account::SANDBOX_ACCOUNT))
}

/// The exit code of a session the user stopped (close, Ctrl+C): 128 + SIGINT, as shells report it.
const STOPPED_EXIT_CODE: u32 = 130;

/// Waits until Kiro exits, or until the user asks to stop. Returns Kiro's exit code, or `None`
/// when the user stopped the session. A wait that fails counts as exit 1.
fn wait_for_exit(running: &launch::Sandboxed) -> Option<u32> {
    loop {
        if console::stop_requested() {
            return None;
        }
        match running.wait(250) {
            Ok(Some(code)) => return Some(code),
            Ok(None) => {}
            Err(error) => {
                eprintln!("ide: cannot wait for Kiro: {error}");
                return Some(1);
            }
        }
    }
}

/// What the session holds with the service: the network filters, the access to the folders
/// Kiro uses (the repo and its settings), and the desktop. [`ServiceSession::end`] undoes each
/// one that was done.
struct ServiceSession {
    folders: Vec<PathBuf>,
    sandbox_sid: Vec<u8>,
    filters: bool,
    /// Folders granted so far, so `end` revokes only those.
    granted: Vec<PathBuf>,
    desktop: bool,
    /// What the session end removed (processes, scheduled tasks, autostart entries), one
    /// label each. Filled by `end`; each one becomes a WIN-PERSIST finding.
    removed: Vec<String>,
}

impl ServiceSession {
    fn new(folders: Vec<PathBuf>, sandbox_sid: Vec<u8>) -> Self {
        Self {
            folders,
            sandbox_sid,
            filters: false,
            granted: Vec::new(),
            desktop: false,
            removed: Vec::new(),
        }
    }

    /// Network filters first, so Kiro never runs without them, then the folders, then the desktop.
    fn begin(&mut self) -> Result<(), String> {
        expect_ok(
            &pipe::send(&format!("SESSION START {}", std::process::id())),
            "start the network filters",
        )?;
        self.filters = true;
        for folder in self.folders.clone() {
            expect_ok(
                &pipe::send(&format!("GRANT {}", folder.display())),
                &format!("give the sandbox account access to {}", folder.display()),
            )?;
            self.granted.push(folder);
        }
        desktop::grant(&self.sandbox_sid)
            .map_err(|error| format!("cannot give the sandbox account the desktop: {error}"))?;
        self.desktop = true;
        Ok(())
    }

    /// Undoes what was done, in the reverse order, and returns the problems found.
    fn end(&mut self) -> Vec<String> {
        let mut problems = Vec::new();
        if std::mem::take(&mut self.desktop)
            && let Err(error) = desktop::revoke(&self.sandbox_sid)
        {
            problems.push(format!("the desktop access was not removed: {error}"));
        }
        for folder in std::mem::take(&mut self.granted) {
            if let Err(message) = expect_ok(
                &pipe::send(&format!("REVOKE {}", folder.display())),
                &format!("take the access to {} back", folder.display()),
            ) {
                problems.push(message);
            }
        }
        if std::mem::take(&mut self.filters) {
            match pipe::send("SESSION END") {
                Ok(reply) => match pipe::parse_session_end_reply(&reply) {
                    Ok(removed) => self.removed.extend(removed),
                    Err(text) => problems.push(format!(
                        "cannot end the session in the service: the service said {text}"
                    )),
                },
                Err(error) => {
                    problems.push(format!("cannot end the session in the service: {error}"));
                }
            }
        }
        problems
    }
}

impl Drop for ServiceSession {
    fn drop(&mut self) {
        // A way out that did not call `end` (a panic, for example) still cleans up.
        for problem in self.end() {
            eprintln!("ide: cleanup: {problem}");
        }
    }
}

/// The finding for one item the session end removed. Each one is WIN-PERSIST (HIGH, PRD
/// FR-DET): a process of the sandbox account outside the job, a scheduled task, a Run value
/// or a Startup file. The item is the target, and it holds names only, never values.
fn persistence_finding(item: &str) -> pks_core::Finding {
    // Entries Windows writes into the sandbox profile on its first use (seen 2026-12-04). They
    // are removed like any other entry, but reported as a NOTICE under WIN-DEFAULT.
    if WINDOWS_DEFAULT_ENTRIES.contains(&item) {
        return pks_core::Finding {
            rule: pks_core::RuleId::new("WIN-DEFAULT"),
            severity: pks_core::Severity::Notice,
            target: item.to_owned(),
            message: "Windows added this entry to the sandbox profile on its first use; it was \
                      removed when the session ended"
                .to_owned(),
            fix: "nothing to do: this is a Windows default, not something the agent started"
                .to_owned(),
        };
    }
    pks_core::Finding {
        rule: pks_core::RuleId::new("WIN-PERSIST"),
        severity: pks_core::Severity::High,
        target: item.to_owned(),
        message: "the sandbox account started or registered this outside the session's job; \
                  it was removed when the session ended"
            .to_owned(),
        fix: "review what the agent started or registered, and do not rely on it running again"
            .to_owned(),
    }
}

/// `Ok` for a reply of `OK`. The reply text of a refusal never contains the password.
fn expect_ok(reply: &Result<String, pipe::PipeError>, what: &str) -> Result<(), String> {
    match reply {
        Ok(text) if text == "OK" => Ok(()),
        Ok(text) => Err(format!("cannot {what}: the service said {text}")),
        Err(error) => Err(format!("cannot {what}: {error}")),
    }
}

/// One session: the signed log, the proxy and the package mirror.
struct Session {
    id: String,
    dir: PathBuf,
    policy_hash: String,
    stop: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
    log: Arc<Mutex<Option<Logger>>>,
    /// The broker pipe's name, while the session runs (Phase 17a.1c).
    broker: Option<String>,
}

impl Session {
    fn start(
        data: &Path,
        effective: &pks_core::policy::Effective,
        repo: &Path,
    ) -> Result<Self, String> {
        let id = new_session_id().map_err(|e| format!("cannot make a session id: {e}"))?;
        let dir = data.join("sessions").join(&id);
        std::fs::create_dir_all(&dir)
            .map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
        let repo_text = repo.to_str().ok_or_else(|| {
            format!(
                "{} is not valid UTF-8, so the session cannot be reviewed",
                repo.display()
            )
        })?;
        std::fs::write(dir.join(pks_detect::REPO_FILE), repo_text)
            .map_err(|e| format!("cannot record the repo path: {e}"))?;
        // The snapshot comes before Kiro starts. Without it the session does not start.
        let commit = pks_core::snapshot::create(repo, &dir)
            .map_err(|e| format!("cannot take the snapshot of {}: {e}", repo.display()))?;
        eprintln!("ide: snapshot {} taken", &commit[..12.min(commit.len())]);
        let key = keys::load_or_create_signing_key(&data.join("keys"))
            .map_err(|e| format!("signing key: {e}"))?;
        let logger = Logger::create(&dir.join("session.jsonl"), key, &id)
            .map_err(|e| format!("cannot open the session log: {e}"))?;
        let log = Arc::new(Mutex::new(Some(logger)));
        let policy_hash = effective.hash();
        let stop = Arc::new(AtomicBool::new(false));
        let mut session = Self {
            id,
            dir,
            policy_hash,
            stop,
            threads: Vec::new(),
            log,
            broker: None,
        };
        // A server that started must not outlive a session that did not.
        if let Err(message) = session
            .start_mirror()
            .and_then(|()| session.start_proxy(effective))
            .and_then(|()| session.start_broker())
        {
            session.close();
            return Err(message);
        }
        Ok(session)
    }

    /// The package mirror on 127.0.0.1:3130. Without its upstream client the session does
    /// not start: it would have no way to check packages.
    fn start_mirror(&mut self) -> Result<(), String> {
        let listener = TcpListener::bind(("127.0.0.1", MIRROR_PORT)).map_err(|e| {
            format!("cannot open the package mirror on 127.0.0.1:{MIRROR_PORT} ({e}); is another session running?")
        })?;
        let upstream = Arc::new(
            pks_registry::upstream::Upstream::new()
                .map_err(|e| format!("cannot start the package mirror: {e}"))?,
        );
        let osv = pks_registry::osv::Osv::new(Arc::clone(&upstream), Box::new(unix_seconds));
        let mirror = Arc::new(pks_registry::mirror::Mirror::new(
            Arc::clone(&upstream),
            &format!("http://127.0.0.1:{MIRROR_PORT}"),
            Box::new(unix_seconds),
            Box::new(osv),
        ));
        let record = mirror_recorder(Arc::clone(&self.log), self.policy_hash.clone());
        let stop = Arc::clone(&self.stop);
        self.threads.push(std::thread::spawn(move || {
            let _ = pks_registry::server::serve_tcp(listener, mirror, record, stop);
        }));
        Ok(())
    }

    /// The egress proxy on 127.0.0.1:3129. Findings are printed and written to the log.
    fn start_proxy(&mut self, effective: &pks_core::policy::Effective) -> Result<(), String> {
        let listener = TcpListener::bind(("127.0.0.1", PROXY_PORT)).map_err(|e| {
            format!(
                "cannot open the proxy on 127.0.0.1:{PROXY_PORT} ({e}); is another session running?"
            )
        })?;
        let log = Arc::clone(&self.log);
        let policy_hash = self.policy_hash.clone();
        let events: pks_proxy::EventSink = Arc::new(move |finding| {
            emit(
                &log,
                &policy_hash,
                "net",
                &finding,
                verdict_of(finding.rule.as_str(), &finding.message),
            );
        });
        let engine = pks_proxy::Engine::new(pks_proxy::Config {
            allow: effective.allow.clone(),
            host_ports: BTreeSet::new(),
            mode: effective.mode,
            resolver: Arc::new(pks_proxy::SystemResolver),
            dialer: Arc::new(pks_proxy::TcpDialer),
            // There is no terminal prompt in this session: nobody can answer, so unknown
            // hosts are denied (PRD FR-NET: deny when headless).
            asker: Arc::new(NobodyAsks),
            events,
            hold: pks_proxy::engine::ASK_HOLD,
        });
        let stop = Arc::clone(&self.stop);
        self.threads.push(std::thread::spawn(move || {
            let _ = pks_proxy::serve_tcp(listener, Arc::new(engine), stop);
        }));
        Ok(())
    }

    fn report(&self, finding: &pks_core::Finding, verdict: &str) {
        emit(&self.log, &self.policy_hash, "ws", finding, verdict);
    }

    /// After Kiro exits: secrets the sandbox wrote into the repo (values are never printed)
    /// and a mass delete against the snapshot.
    fn check_workspace(&self, repo: &Path) {
        for finding in pks_scan::staged::repo_secret_findings(repo, &self.dir) {
            self.report(&finding, "alert");
        }
        match pks_core::snapshot::check_mass_delete(repo, &self.dir, &self.id) {
            Ok(Some(finding)) => self.report(&finding, "alert"),
            Ok(None) => {}
            Err(error) => {
                eprintln!("ide: could not check the workspace against the snapshot: {error}");
            }
        }
    }

    /// The broker pipe on which the sandbox asks the host to open links (Phase 17a.1c). The
    /// pipe belongs to this session, and the sandbox learns its name from the environment.
    fn start_broker(&mut self) -> Result<(), String> {
        let name = pks_sandbox::windows::broker::PIPE_NAME.to_owned();
        let owner = pks_sandbox::windows::account::current_user_sid()
            .map_err(|e| format!("cannot read your account: {e}"))?;
        let sandbox = pks_sandbox::windows::account::account_sid_text(
            pks_sandbox::windows::account::SANDBOX_ACCOUNT,
        )
        .map_err(|e| format!("cannot read the sandbox account: {e}"))?;
        let stop = Arc::clone(&self.stop);
        // Each broker decision goes to the session log under layer "broker", as on Linux.
        let log = Arc::clone(&self.log);
        let policy_hash = self.policy_hash.clone();
        let record: super::windows_broker::Record =
            Arc::new(move |rule: &str, target: &str, verdict: &str| {
                if let Ok(mut guard) = log.lock()
                    && let Some(logger) = guard.as_mut()
                {
                    let _ = logger.append(
                        &pks_core::log::Record {
                            policy_hash: &policy_hash,
                            layer: "broker",
                            target,
                            rule,
                            verdict,
                        },
                        now_ms(),
                    );
                }
            });
        let handler: Arc<dyn pks_sandbox::broker::Handler + Send + Sync> =
            Arc::new(super::windows_broker::ConsoleHost::new(record));
        let serve_name = name.clone();
        self.threads.push(std::thread::spawn(move || {
            if let Err(error) =
                pks_sandbox::windows::broker::serve(&serve_name, &owner, &sandbox, handler, stop)
            {
                eprintln!("ide: the broker stopped: {error}");
            }
        }));
        self.broker = Some(name);
        Ok(())
    }

    /// Stops the proxy, the mirror and the broker, and closes the log with its signed checkpoint.
    fn close(mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(name) = &self.broker {
            // The broker waits for a client; this one wakes it so it sees the stop flag.
            pks_sandbox::windows::broker::wake(name);
        }
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
        if let Ok(mut guard) = self.log.lock()
            && let Some(logger) = guard.take()
            && let Err(error) = logger.finish(now_ms())
        {
            eprintln!("ide: could not close the session log: {error}");
        }
    }
}

/// The proxy's asker when nobody can be asked.
struct NobodyAsks;

impl pks_proxy::Asker for NobodyAsks {
    fn ask(&self, _endpoint: &pks_core::net::HostPort) -> Option<pks_proxy::Answer> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_removed_item_is_a_high_win_persist_finding_with_the_item_as_target() {
        let finding = persistence_finding("process curl.exe (pid 4312)");
        assert_eq!(finding.rule.as_str(), "WIN-PERSIST");
        assert_eq!(finding.severity, pks_core::Severity::High);
        assert_eq!(finding.target, "process curl.exe (pid 4312)");
        assert!(!finding.message.contains('\n'));
        assert!(!finding.fix.is_empty());
    }
}

#[cfg(test)]
mod persistence_finding_tests {
    use super::persistence_finding;

    #[test]
    fn a_windows_default_entry_is_a_notice_and_anything_else_is_high() {
        let default = persistence_finding(
            r"Software\Microsoft\Windows\CurrentVersion\Run value OneDriveSetup",
        );
        assert_eq!(default.rule.as_str(), "WIN-DEFAULT");
        assert_eq!(default.severity, pks_core::Severity::Notice);
        let other =
            persistence_finding(r"Software\Microsoft\Windows\CurrentVersion\Run value PksTest");
        assert_eq!(other.rule.as_str(), "WIN-PERSIST");
        assert_eq!(other.severity, pks_core::Severity::High);
    }
}
