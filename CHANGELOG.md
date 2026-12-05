# Changelog

## 1.0.6 - 2026-12-04
### Added
- **Windows beta release**: First Windows download with PowerShell installer, SHA-256 verification, and Sigstore signing. The sandbox is included (Phase 17a/17e complete).

- **Windows sandbox**: `pumpkin-shell kiro` runs Kiro as the separate local account `pks-sandbox`, with network filters allowing only loopback TCP, and session cleanup on window close.

- **Windows brokers**: URL open, OAuth callback, and git push approval through the host UI.

- **Windows port publishing**: When a program the agent starts inside the sandbox opens a local port, a desktop popup asks "Open Preview" or "Deny". Deny is the default.

### Changed
- Version bumped to **1.0.6** for Windows beta release.

### Fixed
- Windows CI failures: Fixed `PROCESS_ACCESS_RIGHTS::from_raw` not found in windows-rs by using tuple constructor `PROCESS_ACCESS_RIGHTS(value)`.
- Windows pipe protocol: Added `SessionStart` request handling to properly check for duplicate sessions.

## Unreleased

### Added
- Windows preview download (Phase 21): `pumpkin-shell_windows_x86_64.zip`, a
  `.sha256` file, a Sigstore bundle and a PowerShell installer (`install.ps1`),
  all attached to the release and signed with cosign. The zip has no Windows
  sandbox yet, and it is not signed with an Authenticode certificate, so Windows
  shows a SmartScreen warning. The README says so.

- Windows sandbox, on `main` (PR #46, not released): `pumpkin-shell kiro`
  runs Kiro as the separate local account `pks-sandbox`, with its own settings folder
  (updates off), network filters that allow only loopback TCP, and a session cleanup on
  window close. `windows install` sets up the account, the service and the Kiro copy in
  one administrator command; `windows uninstall` removes them. `doctor` reports the
  account, the service and the Kiro copy on Windows.
- Windows sandbox limits are listed in the README. Loopback TCP to any port is an
  exception to the sandbox rules (PRD section 11), needed for Kiro's agent.

### Fixed
- Restored the project README, which had been replaced by a personal profile text.

## 1.0.5 - 2026-12-01
### Added
- Port popup. When a program the agent starts inside the sandbox opens a local
  port, a desktop popup asks "Open Preview" or "Deny". Deny is the default. Open
  Preview shares that port with this computer at `http://127.0.0.1:<PORT>/`, with
  no restart. Only programs started from a shell inside the sandbox are offered.
- `--no-publish-prompt` on `kiro` and `ide` turns the popup off. `--publish`
  still works.
- Shares are listed in each session on the dashboard (ports and their state), and
  each share opening or closing prints a line in the terminal.
- `pumpkin-shell doctor` reports whether the popup can work: zenity and a desktop.
- README: how to share a port, the popup's limits, and a separate browser profile
  for shared apps.
### Security
- A share closes when its server stops. A server that starts again on that port
  is asked about again.
- A port the user denied is not offered again in the same session. A session
  shows at most 8 popups, one at a time.
- The host side of a share listens on 127.0.0.1 only.
### Fixed
- Sandbox listeners are found in the sandbox's own network namespace. Before,
  they were looked up in the host's namespace, so no popup appeared.


## 1.0.4 - 2026-11-23

### Added
- `--publish <PORT>` on `kiro` and `ide` (repeatable). A server the agent starts
  inside the sandbox on that port is reached at `http://127.0.0.1:<PORT>/` on
  this computer. Only the given port is shared, only on 127.0.0.1, and the share
  ends with the session. Each share and close is written to the signed log
  (`layer = "pub"`, rule `PUB-SHARE`). Ports 0, 3128 and 8765 are refused.

### Fixed
- When the far end of a relay closes, the client now sees the close at once. Before,
  a browser waited until its own timeout.

## 1.0.3 - 2026-11-23

### Added
- `pumpkin-shell kiro` and `pumpkin-shell ide` without a folder open a zenity
  window to choose one. The command to type next time is printed first. If
  zenity is not installed, the command prints the usage line and exits with 2.

- A start banner in orange when `kiro` or `ide` starts in a terminal. It lists
  the IDE, the project, the sandbox and the dashboard link. It is not printed into
  pipes, and it has no color when NO_COLOR is set.
- `kiro` and `ide` start the dashboard in the background and print its link.
  `--no-dashboard` turns this off. If the port is busy, the banner says so.

### Changed
- The folder argument is optional. It no longer defaults to the current folder,
  so `pumpkin-shell kiro` with no argument opens the window. Use
  `pumpkin-shell kiro .` for the current folder.

## 1.0.2 - 2026-11-23

### Added
- Built-in Kiro profile (`profiles/kiro.toml`): the eight exact endpoints a Kiro
  installation needs are allowed by default. Kiro sign-in works with no policy
  file. Your own policy can still add or tighten hosts.

## 1.0.1 - 2026-11-23

### Added
- `pumpkin-shell dashboard`: Pumpkin-Shell Watch, a read-only page on 127.0.0.1
  (default port 8765). It checks each session log with the `log verify` code and
  shows findings by severity, network blocks, decoy reads and refused packages.
  It refreshes every 2 seconds. Checked against 25 real sessions.
- `pumpkin-shell kiro [PATH]`: same as `pumpkin-shell ide kiro [PATH]`.
- `packaging/install.sh`: downloads a release package, checks its cosign
  signature, and installs it only when the check passes.
- Each release also has a stable file name, `pumpkin-shell_amd64.deb`, with its
  own signature bundle, so the README link never needs a version number.
- The Debian package loads the AppArmor profile on Ubuntu 24.04 when unprivileged
  user namespaces are restricted, and removes it on uninstall.

### Changed
- README install: two steps. Download the `.deb` and install it with `apt`, then
  open a project in Kiro. Build from source moved to Advanced. The other install
  options are removed.
- The `kiro` help check no longer depends on the program name, which Windows
  prints as `pumpkin-shell.exe`.

### Fixed
- CLI tests no longer fail on Windows when the runner forces colored output.

## 1.0.0 - 2026-11-22

First release. Linux, with Kiro as the supported IDE.

- Sandbox: bubblewrap, Landlock and seccomp. No root at runtime.
- Egress proxy: exact host allowlist, private and metadata addresses blocked,
  an ask prompt for unknown hosts.
- npm and PyPI mirror: 72-hour version cooldown, packages under 30 days old
  blocked, OSV malware lookup, typosquat warnings, integrity check, install
  scripts off by default.
- Workspace integrity: protected files staged for review, snapshot and restore,
  decoy credentials.
- Detection rules with severity levels, alerts, pause on CRITICAL, and review.
- Signed, hash-chained session log with `log verify`.
- `scan` for agent-escape setups, `doctor`, `policy check`, `trust`.
- Escape corpus v1: 32 of 32 attacks pass on Linux.
- Not in 1.0.0: Windows, VS Code, Cursor, Windsurf.
