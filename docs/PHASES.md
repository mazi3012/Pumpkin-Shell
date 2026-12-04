# Pumpkin-Shell: implementation phases

Ordered roadmap for building v1.0. Work one phase at a time, in number order. A phase is done only when every line in its **Done when** list passes.

- Scope and requirements: [PRD.md](PRD.md). PRD task numbers (§12) are shown as `T1`–`T16`.
- Decisions and open questions (`Q1`–`Q6`): [DECISIONS.md](DECISIONS.md).
- Dev machine baseline and conventions: [PLAN.md](PLAN.md).

## Overview

| Phase | Name | PRD | Platform | Milestone | Status |
|---|---|---|---|---|---|
| 1 | Dev environment | PLAN Step 0 | Linux | | done (1.3 optional, not installed; 1.4 applied 2026-11-20) |
| 2 | Workspace skeleton and CI | T1 | Both | | done (PR #1 merged) |
| 3 | `doctor` (Linux) | T1 | Linux | | done (PR #2 merged) |
| 4 | `scan` | T4 | Both | **v0.1** | done (PR #5 merged, CI green on both runners; step 4.12 tag v0.1 pending) |
| 5 | Linux PoC: Kiro in bwrap | T2 | Linux | | done (PR #6 merged, CI green; accepted with a VS Code stand-in, real Kiro test is PRD scenario 2) |
| 6 | Windows PoC: Kiro as `pks-sandbox` | T3 | Windows | | done (PR #40 merged). Scheduled-task escape check moved to Phase 16 step 16.6 (DECISIONS 2026-12-02) |
| 7 | Policy and signed log | T5 | Both | | done (PR #7 merged, CI green on both runners) |
| 8 | Linux `ide` backend | T6 | Linux | | done (PR #8 merged at e9daf3f, CI green on both runners; Kiro reaches its sign-in screen) |
| 9 | Egress proxy | T7 | Both | | done (PR #9 merged at f8ce48c) |
| 10 | Workspace integrity (Linux) | T8 | Linux | | done (PR #10 merged) |
| 11 | Notifications and review | T9 | Linux | | done (PR #11 merged; done-when checked with VS Code 2026-11-21, Kiro run pending; 11.4 deferred, DECISIONS Q7) |
| 12 | Brokers | T10 | Linux | | done (PR #12 merged; Kiro sign-in and git push checked by hand 2026-11-21; Windows CI green) |
| 13 | Code-OSS adapter, VS Code, Cursor, Windsurf | T11 | Linux | | deferred: after first release |
| 14 | npm and PyPI mirror | T12 | Linux | | done (PR #13 merged; 7 clients through the mirror, scenario 5 accepted as mirror-level test) |
| 15 | Linux exec/connect auditing | T13 | Linux | | done (PR #14 merged; scenarios 7 and 9 tests, fail-closed tests; first real Kiro check 2026-11-22) |
| 16 | Windows enforcement | T14 | Windows | | 16a done (PR #43 merged; repair fix PR #45 merged; CI green on `main` at 8258316). 16b merged (PR #46, CI green on `main` at 8e88ef7). Phase 16 is done with 16c (2026-12-04): scenario 10 recorded in `docs/poc/windows-kiro.md`, and the wide loopback rule kept (DECISIONS 2026-12-04) |
| 16c | Windows close-out: PRD scenario 10 on Windows, live checks, loopback decision | PRD 14b | Windows | | done (PR #48 merged; 16c.2 and 16c.4 done 2026-12-04; first Windows release, phase 1 of 3) |
| 17 | Windows parity | T15 | Windows | | deferred: after first release |
| 18 | v1.0 release (first release: Linux, Kiro) | T16 | Linux | **v1.0** | released: v1.0.0 (PR #16, 2026-11-22), patches to v1.0.4, and v1.0.5 (PR #36; tag and signed packages 2026-12-01, Latest). Corpus v1 32/32 passed 2026-12-01. Open: the done-when install check on Ubuntu 24.04 (under 5 minutes) is not verified |
| 19 | Local dashboard (after first release) | FR-DASH | Linux | | done (Pumpkin-Shell Watch; tests and screenshot 2026-11-22) |
| 20 | Publish a sandbox port to the host (after 1.0.3) | FR-PUB | Linux | | done (PR #23, #26, #27, #28, #29, #30, #31, #32, #33 merged; 20.1 to 20.8 built; CI green) |
| 21 | Windows free distribution (zip, hash, Sigstore, PowerShell install, Scoop) | PRD §9 | Windows | | merged (PR #41, CI green). First Windows release, phase 3 of 3. Open: the release-tag check (needs the 1.0.6 decision); Scoop after the first Windows release. Not done until the release check passes |
| 17a | Windows brokers: URL open, OAuth callback, git push approval | PRD 10 | Windows | | in-progress (branch `phase-17a-windows-brokers`; first Windows release, phase 2 of 3, one PR with 17e) |
| 17b | Windows workspace integrity: staged writes, review, decoys, mass delete | PRD 8 | Windows | | deferred: after the first Windows release |
| 17c | Windows network and process monitor: ETW, WFP audit, ask prompt, host_ports | PRD 13 | Windows | | deferred: after the first Windows release |
| 17d | Windows alerts and control: toasts, pause, resume, kill, watch, dashboard start, folder picker | PRD 15 | Windows | | deferred: after the first Windows release (the dashboard start is built and stays in) |
| 17e | Windows published ports (asked for by the user on 2026-12-04) | FR-PUB | Windows | | in-progress (branch `phase-17a-windows-brokers`, one PR with 17a; step 17e.1 done) |
| 22 | Windows release verification: escape corpus, the claimed scenarios on Windows 10 and 11 | PRD 16 | Windows | | todo; first Windows release, phase 3 of 3 |

**First-release scope (set 2026-11-21, see DECISIONS.md):** Linux and Kiro only. Phases 6, 13, 16 and 17 are deferred until after the first release. Phase 6 keeps its number, and it is out of order on purpose. The PRD runs the Windows proof of concept early, so the design can change before anything depends on it. Nothing in the first release waits on Phase 6.

Status values: `todo`, `in-progress`, `in-review (PR #<n>)`, `done`, `blocked: <reason>`. Update this table when a phase changes state.

---

## Phase 1: Dev environment

**Goal:** a machine that can build, lint and audit Rust code.

1.1. Install Rust with rustup (stable toolchain plus `clippy` and `rustfmt`). Use rustup, not apt: apt ships Rust 1.75, which is too old for current crates.
1.2. `cargo install --locked cargo-deny cargo-audit`.
1.3. Optional: install the `gh` CLI for CI and releases.
1.4. Optional, recommended: `sudo chmod -R go-w /usr/share/kiro` (67 world-writable files found, see PLAN.md).
1.5. Make the first git commit of the existing docs and steering, so later phases have a clean diff baseline.

**Done when:**
- `cargo --version`, `cargo clippy --version`, `cargo deny --version`, `cargo audit --version` all succeed.
- `git log` shows at least one commit.

**Needs from you:** approval to install the tools in 1.1 and 1.2. 1.4 needs sudo.

---

## Phase 2: Workspace skeleton and CI

**Goal:** an empty but buildable workspace with CI on Linux and Windows.

2.1. Root `Cargo.toml` workspace, `rust-toolchain.toml` (pinned stable), `deny.toml`, and a committed `Cargo.lock`.
2.2. Crate `pks-cli` only (binary `pumpkin-shell`, clap derive). Other crates are created in the phase that first uses them, per the no-dead-code rule in `tech.md`: `pks-core` in Phase 3, `pks-scan` in Phase 4, `pks-sandbox` in Phase 8.
2.3. `pumpkin-shell --version` and `--help` work, with integration tests.
2.4. GitHub Actions workflow on `ubuntu-latest` and `windows-latest`: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`, `cargo deny check`, `cargo audit`.
2.5. Add `target/` to `.gitignore`.

**Done when:**
- [x] All CI jobs pass locally on Linux (fmt, clippy, test, cargo-deny, cargo-audit; checked 2026-11-19).
- [x] CI is green on both runners: `check (ubuntu-latest)` and `check (windows-latest)` passed on PR #1 (merged into `mazi3012/pumpkin-shell` main at e6c5c25).
- [x] PR opened and merged: PR #1, `mazi3012/pumpkin-shell`.

Steps: 2.1 [x], 2.2 [x], 2.3 [x] (5 tests pass), 2.4 [x] CI runs on both runners, 2.5 [x].

**Blocked by:** Q1 (final binary name) only if you want a different name than `pumpkin-shell`. Q6 (license) for crate metadata; `license` can stay unset until decided.

---

## Phase 3: `doctor` (Linux)

**Goal:** `pumpkin-shell doctor` tells the user whether this machine can run the sandbox, and how to fix it if not.

3.0. Create crate `pks-core` with the shared types `doctor` needs: `Severity` (INFO, NOTICE, WARN, HIGH, CRITICAL), `RuleId`, `Finding` (rule, severity, target, message, fix hint). Rules are data, so `doctor`, `scan`, the watcher and the proxy share one type. Add only the types this phase uses.
3.1. Check framework: each check returns pass / warn / fail plus a one-line fix.
3.2. Kernel version (≥ 5.13 required, ≥ 6.7 recommended).
3.3. `bwrap` present and ≥ 0.8.
3.4. Unprivileged user namespaces allowed. Read `kernel.apparmor_restrict_unprivileged_userns` where it exists, and prove it by trying to create a user namespace.
3.5. Landlock ABI version (probe with the `landlock` crate, not a `/proc` file).
3.6. seccomp user notification support (probe the syscall; there is no `/proc` flag for it).
3.7. Display type: Wayland, X11, or none. X11 prints the risk warning (Q4).
3.8. IDE install permissions: report world-writable or non-root-owned files under the Kiro install (rule `SYS-IDE-TAMPERABLE`).
3.9. Human output and `--json` output.

**Done when:**
- [x] On this machine `doctor` passes the kernel, bwrap, userns and Landlock checks, warns about X11, and reports `SYS-IDE-TAMPERABLE` for `/usr/share/kiro` (67 of 4916 files, checked 2026-11-20).
- [x] Unit tests cover version parsing and each check's pass/fail mapping (10 unit tests in `doctor/checks.rs`).
- [ ] Windows CI runs the new code (not yet pushed).

Steps: 3.0 [x] `pks-core` (RuleId, Severity, Finding), 3.1 [x], 3.2 [x], 3.3 [x], 3.4 [x] (AppArmor sysctl read; fail path covered by unit test only), 3.5 [x] Landlock ABI v8, 3.6 [x] seccomp notify probe, 3.7 [x] X11 warning, 3.8 [x] `SYS-IDE-TAMPERABLE`, 3.9 [x] human and `--json`.

---

## Phase 4: `scan` → v0.1

**Goal:** a static scanner that finds agent-escape setups in a repo and works in CI. Pure Rust, no sandbox needed.

4.0. Create crate `pks-scan`.
4.1. Workspace walker: respects `.gitignore`, never follows symlinks out of the repo, compares paths by component (CVE-2025-54794).
4.2. `WS-HIDDEN-UNICODE`: tag chars U+E0000–U+E007F, bidi controls, zero-width characters. Report file, line and code point.
4.3. `WS-AUTOAPPROVE`: `chat.tools.autoApprove` in `.vscode/settings.json` (and Cursor/Windsurf equivalents); MCP `autoApprove` in `.kiro/settings/mcp.json`, `.mcp.json`, `.cursor/mcp.json`.
4.4. MCP server inventory: list every configured MCP server and its command.
4.5. Kiro command hooks in `.kiro/hooks/` (any hook with a `command` action).
4.6. `.vscode/tasks.json` tasks with `runOptions.runOn: "folderOpen"`.
4.7. `.yarnrc.yml` `yarnPath`.
4.8. `.git/config` `core.fsmonitor` and `core.hooksPath`; executable files in `.git/hooks`.
4.9. NTFS alternate data streams (Windows build only).
4.10. Output: human text and `--json`. `--ci` exits 0 when clean, 1 when findings at or above a threshold, 2 on error.
4.11. One fixture repo per rule under `tests/fixtures/scan/`, plus one clean repo.
4.12. Tag release **v0.1** with binaries for Linux and Windows.

**Done when:**
- [x] Every fixture produces exactly its expected finding; the clean repo produces none (`crates/pks-scan/tests/fixtures.rs`, 23 tests; run 2026-11-19).
- [x] `pumpkin-shell scan --ci` exits 1 on the hidden-Unicode fixture (`crates/pks-cli/tests/scan.rs`, 10 tests) and the CI workflow has a step that fails unless that exit code is 1 (PRD scenario 11).
- [x] CI is green on both runners: `check (ubuntu-latest)` and `check (windows-latest)` passed on PR #5 and again on `main` at 34e12c6. The Windows ADS tests ran there for the first time.

Steps: 4.0 [x], 4.1 [x] (`ignore` crate; `--no-ignore` for CI), 4.2 [x], 4.3 [x] (`settings.json` in `.vscode`, `.cursor`, `.windsurf`; MCP in `.kiro/settings`, `.mcp.json`, `.cursor`, `.vscode`), 4.4 [x] (rule `WS-MCP-SERVER`), 4.5 [x] (rule `WS-KIRO-HOOK`), 4.6 [x], 4.7 [x], 4.8 [x], 4.9 [x] (ran green on the Windows runner), 4.10 [x], 4.11 [x] (`ws-ads` has no fixture directory: an alternate stream cannot be stored in git, so its test creates one at run time), 4.12 [ ] not done: tagging **v0.1** needs your OK after the merge, and Linux and Windows binaries need a release workflow that does not exist yet.

Tests: 95 in the workspace (pks-core 2, pks-scan 45 unit + 23 fixture, pks-cli 11 unit + 4 + 10). Two protections were broken on purpose to confirm the tests fail (reading `.ignore` files, matching `.kiro/hooks` by string prefix).

**Note:** JSON config files such as `settings.json` allow comments (JSONC). Parse them with a JSONC-tolerant parser. Done: `jsonc-parser`.

---

## Phase 5: Linux PoC: Kiro in bwrap

**Goal:** prove Kiro runs inside bubblewrap before building the real backend. Shell script first, Rust later.

5.1. Script `scripts/poc/linux-kiro.sh`: bwrap with a test HOME, `--unshare-all`, `--die-with-parent`, `--new-session`, read-only root, read-write repo, fresh `/proc`.
5.2. Make the GUI work: X11 (direct with opt-in warning, or Xpra/Xephyr per Q4), GPU (`/dev/dri`), `/dev/shm`, fonts.
5.3. Keep Chromium's own sandbox working through nested user namespaces. Never pass `--no-sandbox`.
5.4. No network, or a stub proxy only.
5.5. Record every breakage and the minimum permission that fixed it in `docs/poc/linux-kiro.md`.

**Done when:**
- [x] Kiro opens the repo and edits a file. **Accepted by the user on 2026-11-19 as met with a stand-in.** Not fully met: Kiro starts in the sandbox but stops at its Sign in screen (needs the Phase 12 broker). A file edit through the GUI was shown with VS Code, which has the same Code-OSS base, not with Kiro.
- [x] `cat ~/.ssh/*` from the IDE's terminal fails (VS Code terminal; `--check` gives the same 23 passing probes for Kiro).
- [x] No network except the stub: no network at all, no stub yet (Phase 9).

Steps: 5.1 [x], 5.2 [x] (Xephyr; GPU and `/dev/shm` not needed, fonts from `/usr`), 5.3 [x] (nested userns; `--disable-userns` makes Chromium abort), 5.4 [x] (no network), 5.5 [x] (`docs/poc/linux-kiro.md`).

**Decision (user, 2026-11-19):** Phase 5 is accepted with VS Code as the stand-in. The real Kiro test is PRD scenario 2 (Kiro sign-in), after the Phase 9 proxy and the Phase 12 callback relay.

**Blocked by:** none. Q4 was decided on 2026-11-19: Xephyr.

---

## Phase 6: Windows PoC: Kiro as `pks-sandbox` (deferred: after first release)

**Goal:** prove the Windows design (separate user, WFP, Job Object) before building on it.

**Status (2026-12-02): in-progress.** Done-when items: Kiro runs as `pks-sandbox` (from a copy, see `docs/poc/windows-kiro.md`); `.ssh` read denied (proxy test on `.aws`, a dummy `.ssh` canary exists); direct `curl` fails. Open: scheduled-task escape check (moved to Phase 16). Results and commands: `docs/poc/windows-kiro.md`.

6.1. Create local non-admin user `pks-sandbox` manually.
6.2. Run Kiro as that user inside a Job Object with kill-on-close.
6.3. WFP filters by the user's SID: only loopback to a stub proxy port allowed.
6.4. Test escapes: processes started through WMI `Win32_Process.Create` and `schtasks` must stay network-blocked, and cleanup must remove them.
6.5. Record findings in `docs/poc/windows-kiro.md`.

**Done when:**
- Kiro runs; `C:\Users\<you>\.ssh` is denied; a direct `curl` fails.

**Blocked by:** Q5 (Windows machine or VM), Q2 (admin install acceptable).

---

## Phase 7: Policy and signed log

**Goal:** the trusted host-side policy and tamper-evident log every later layer writes to.

7.1. Policy schema in TOML: user policy at `~/.config/pumpkin-shell/policy.toml` (`%APPDATA%\Pumpkin-Shell\` on Windows).
7.2. Repo `pumpkin-shell.toml` merge that can only tighten; loosening attempts raise `POL-UNTRUSTED` and are ignored.
7.3. `pumpkin-shell trust` pins the repo policy hash.
7.4. Signed log, JSONL fields: `v`, `session`, `seq`, `ts`, `prev`, `policy_hash`, `layer`, `target`, `rule`, `verdict`, `sig` (ed25519 via `ed25519-dalek`, hashes via `sha2`).
7.5. Key stored outside any sandbox-visible path. Signed checkpoint at session end.
7.6. `pumpkin-shell log verify`: checks chain, signatures and checkpoint.

**Done when:**
- [x] Tests show `log verify` fails after editing, deleting, reordering or truncating any line: every field of every line, every line deleted, every pair swapped, every tail cut, a cut in the middle of a line, and a cut with the checkpoint also deleted (`pks-core` `log::tests`, and `pks-cli/tests/policy_log.rs` through the real binary).
- [x] A repo policy that loosens a rule is rejected with `POL-UNTRUSTED`: every rule and every lower action, the mode, and a user policy as the baseline (`policy::tests`, `policy_log.rs`).
- [x] CI is green on both runners: PR #7 merged at `354478e`, `check (ubuntu-latest)` and `check (windows-latest)` passed.

Steps: 7.1 [x] (`policy.rs`, version 1 schema), 7.2 [x] (`merge`, `resolve`; CLI `policy check`), 7.3 [x] (`trust`, pins in the host data dir, not in the repo), 7.4 [x] (ed25519 via `ed25519-dalek` 3.0.0, SHA-256 via `sha2` 0.11.1), 7.5 [x] (key in `<data dir>/keys`, mode 0700/0600, refused if looser or a symlink; "never visible to the sandbox" is enforced by the Phase 8 mounts, which must not include the data dir), 7.6 [x] (`log verify`).

Tests: 224 in the workspace (pks-core 114, pks-scan 68, pks-cli 42). All mutation checks pass: 13 mutants of the log verifier, 13 of the policy and trust code, each caught by at least one test. Two gaps found that way (chain check, last-hash check) got their own tests, and a plain-`verify` mutant is caught by a weak-key forgery test.

Demo: `cargo run -p pks-core --example sample_log -- /tmp/pks-demo`, then `cargo run -p pks-cli -- log verify /tmp/pks-demo/session.jsonl --key-dir /tmp/pks-demo/keys`. Edit, delete, reorder or cut the file and verify fails with the reason.

Not done on purpose: a writer that reopens a closed or crashed session (`Logger` is create-only; a log with no checkpoint is checked with `--allow-open`), and plain `pumpkin-shell log` (a viewer). Nothing in the product writes logs yet; the proxy (Phase 9) is the first user.

---

## Phase 8: Linux `ide` backend

**Goal:** `pumpkin-shell ide kiro .` launches Kiro in the sandbox from Rust, using what Phase 5 learned.

8.0 [x]. Create crate `pks-sandbox` with the `SandboxBackend` trait and its Linux implementation behind `#[cfg(target_os = "linux")]`. The Windows implementation is added in Phase 16.
8.1 [x] (`linux/bwrap.rs`, tested) Implement `SandboxBackend` for Linux: build the bwrap argument vector (never a shell string).
8.2 [x] (read-only `/usr`, read-write repo and IDE home, tested) Read-only root including the IDE install, read-write repo, persistent per-IDE home.
8.3 [x] (`--clearenv` plus an exact allowlist, tested) Filtered environment. Not passed in: `SSH_AUTH_SOCK`, D-Bus session bus, `docker.sock`, `/run/user/$UID`.
8.4 [x] (Landlock ABI 1 required, newer rights best-effort; seccomp blocks TIOCSTI with EPERM; tested) Landlock as a second layer; seccomp filter blocking `TIOCSTI`.
8.5 [x] (`--unshare-all`, loopback only, no proxy yet) No network yet (Phase 9 adds the proxy).

**Done when:**
- [~] `pumpkin-shell ide kiro .` opens Kiro on this repo. **Partly met:** `pumpkin-shell ide kiro` starts Kiro in the sandbox on a nested display and Kiro shows its Sign in screen (screenshot). It stops there, as in Phase 5, because sign-in needs Phases 9 and 12. The repo is mounted at `/workspace`; the repo open itself is not visible until sign-in.
- [~] `~/.ssh`, `SSH_AUTH_SOCK` and the D-Bus session bus are unreachable from Kiro's terminal. **Verified with the same sandbox and IDE binary, not Kiro's terminal:** the 26 isolation probes in `tests/sandbox.rs` run inside the real sandbox and pass. Kiro's own terminal was not driven.


Tests: pks-sandbox 23 unit tests (spec refusals, bwrap argument list, display lookup); pks-cli `tests/sandbox.rs`, 8 tests that run real sandboxes: 26 isolation probes, a failing probe reported, Landlock write allow and deny, TIOCSTI EPERM and other ioctls unaffected, two refusal paths. Mutation checks: skipping seccomp, skipping Landlock, dropping `--unshare-all` and sharing the network each fail at least one test.

Found and fixed while testing: Chromium's setuid check failed under Landlock until `/proc` was writable (it writes `uid_map` for the namespaces it creates). The sandbox's `/proc` lists only its own processes, so the write reaches no host process (see DECISIONS).

Not done in Phase 8: VS Code (`ide code`) was not run; it is the same code path but untested. No GPU device (`/dev/dri`), no Wayland.
---

## Phase 9: Egress proxy

**Status: done.** Merged as PR #9 (f8ce48c). Open note carried forward: Kiro Extensions need `open-vsx.org` and `openvsx.eclipsecontent.org`, which are not in the allowlist (see DECISIONS.md).

**Goal:** the only network path out of the sandbox. Adds crate `pks-proxy`.

9.1. [x] Host proxy on a Unix socket, with a relay inside the sandbox on loopback (`pumpkin-shell sandbox-relay` on `127.0.0.1:3128`, started by `sandbox-init` before the seccomp filter).
9.2. [x] HTTP CONNECT allowlist of exact `host:port`. Wildcards are refused by `HostPort::parse` (tests in `pks-core`) and in the user policy `[network]` (test `a_wildcard_endpoint_in_the_user_policy_is_an_error`). A repo policy cannot add endpoints (`parse_repo` refuses `[network]`).
9.3. [x] Proxy resolves DNS itself, checks every resolved address, and dials the checked address. Refused: private, loopback, link-local, unspecified, multicast, documentation, CGNAT and metadata addresses (`addr.rs`, tests in `pks-proxy`).
9.4. [x] Unknown hosts are held for `ASK_HOLD` (20 s) and asked through the `Asker`; no answer or "deny" is refused; monitor mode allows and reports `NET-UNKNOWN-DOMAIN`. The terminal prompt in `ide` is not yet tested on a live terminal.
9.5. [x] Optional `host_ports` relays. Set in the user policy only: `[network] host_ports = [5432]`. The sandbox listens on `127.0.0.1:<port>` for each listed port and sends `CONNECT 127.0.0.1:<port>` to the proxy. The proxy dials only that exact loopback address and only for listed ports, and logs `NET-HOST-PORT` as NOTICE. Port 0 and 3128 are refused. Tests: engine (listed port dialed on loopback and reported; unlisted loopback port and `localhost` refused), relay unit tests (CONNECT sent, bytes copied, refusal closes), policy tests, and one real sandbox test (a host service on a listed port answers inside the sandbox, an unlisted port does not).
9.6. [~] `NET-LARGE-UPLOAD` (WARN above 10 MB per connection, test `a_large_upload_raises_one_warning`). Limit: the count is per connection, not per host, and there is no exemption for model-API hosts yet.
9.7. [x] Kiro IDE allowlist. Source: kiro.dev/docs/privacy-and-security/firewalls ("required by all Kiro products" and "every Kiro IDE installation" lists). Confirmed on 2026-11-19 with a monitor session (`a718a3b9`, 171 entries, checkpoint verified) and an enforce session (`b440c9f8`): sign-in persisted, two chat messages answered, zero blocked or monitored hosts. Eight entries: `app.kiro.dev`, `assets.app.kiro.dev`, `prod.us-east-1.auth.desktop.kiro.dev`, `prod.download.desktop.kiro.dev`, `runtime.us-east-1.kiro.dev`, `management.us-east-1.kiro.dev`, `telemetry.us-east-1.kiro.dev`, `q.us-east-1.amazonaws.com`. The last one is required by the vendor but was not seen in our sessions. Not on the profile: Chromium and Firefox background hosts, `kiro-prod-us-east-1.auth.us-east-1.amazoncognito.com` and `*.shortbread.aws.dev` (not in the IDE list).

**Done when:**
- [x] Kiro chat works through the proxy: enforce-mode session `b440c9f8`, signed in with the sandbox home, two chat replies, no blocked entries.
- [~] An unknown domain triggers the ask prompt. The engine asks through the `Asker` (engine tests with a fake asker), and the terminal prompt parses its answers (`ide::tests`: once/session allow, deny, empty line and end of input deny). A live prompt was not triggered: with the Kiro allowlist in enforce mode, Kiro did not contact an unlisted host in a 240 s run. Left open until a live run shows the prompt.
- [x] A request to `169.254.169.254` is blocked: the sandbox probe `proxy refuses cloud metadata` gets `CONNECT tunnel failed, response 403` through the relay, and the direct probes show no route to it. A LAN address is refused by the engine test `an_ip_literal_on_a_private_address_is_refused_without_a_lookup`.

Steps: 9.1 to 9.4 and 9.6 are in the branch. Test results are in the Phase 9 pull request.

---

## Phase 10: Workspace integrity (Linux)

**Goal:** protected files are staged, not written; the user can always recover.

10.1. [x] Protected paths bind-mounted from a staging copy (`WS-PROTECTED-WRITE`). The 12 PRD paths plus an in-repo `core.hooksPath` target. Existing paths are copied to `<session>/staging/`; missing ones get an empty staged file or directory and an empty mount point in the repo, removed at exit. Parent directories (`.git`, `.kiro`) are bound over themselves so they cannot be renamed. Symlinks, wrong types, special files and trees over 10,000 files or 64 MiB are refused before the session starts. At exit each staged copy is compared with its start state (content and mode) and each change is a HIGH finding, printed and logged with verdict `staged`. Tests: 17 in `pks-core::workspace`, bind checks in `pks-sandbox`, and two real-sandbox tests. Not done here: the "host inotify watcher" of the PRD is not needed, because every protected path is covered by a mount, including ones that do not exist yet.
10.2. [x] `WS-AUTOAPPROVE` on staged config changes: CRITICAL, staged. The config rules of `scan` (`pks-scan::staged::review`) run on each staged file the sandbox added or changed. Auto-approve turned on, or an MCP server or command hook added, is CRITICAL. An unparseable config is HIGH, never a pass. Pausing is Phase 11. Tests: 6 unit tests in `pks-scan::staged`, PRD scenarios 3 and 4 in the real sandbox.
10.3. [x] Watched paths held for review (`WS-WATCHED-CHANGE`, HIGH). Decided 2026-11-21 (option C): the sandbox works on a staged copy of each watched path, as protected paths do (10.1), so only the sandbox's writes are in the copy and nothing is applied to the repo. An overlayfs was rejected for watched paths: overlayfs cannot mount on a single file, and most watched paths are files (checked on this kernel). The earlier exit-time comparison with the snapshot (first version of 10.3) was removed on the user's confirmation (2026-11-21), with its helpers in `snapshot.rs` and five unit tests. Test: `an_edit_to_a_watched_file_is_held_and_the_repo_is_unchanged` in the real sandbox, and 2 unit tests in `pks-core::workspace`. The 11 watched paths (`.github/workflows`, `package.json`, `Makefile`, `Dockerfile`, `.devcontainer`, `conftest.py`, `setup.py`, `.pre-commit-config.yaml`, `.kiro/steering`, `AGENTS.md`, `.cursorrules`) are staged like protected paths, so symbolic links are refused and a missing one gets a mount point removed at exit.
10.4. [x] Snapshot before launch: working tree including untracked non-ignored files, via a temporary index in a bare git directory in the session dir (`snapshot.git`). `ide` refuses to start if the snapshot fails. `pumpkin-shell restore <sid> [--into DIR]` writes it into a new directory (default `<data>/restores/<sid>`). Tests: `pks-core` snapshot (7) and `pks-cli` restore (5, Linux). Not yet: a live `ide` run that shows the snapshot line (needs a GUI session).
10.5. [x] `WS-MASS-DELETE` (> 50 files or > 20% of the snapshot files) with a restore hint. Checked when the IDE exits, against the snapshot; it is HIGH, printed, and logged as layer `ws`. Tests: thresholds, a whole-directory delete, a few files in a large repo, and PRD scenario 8 in the real sandbox (`rm -rf src` inside, detected outside, restored). Limit: it is found at exit, not while the IDE runs; a live check comes with the watcher in Phase 11.
10.6. [x] Decoy `.ssh/id_ed25519`, `.aws/credentials` and `.config/gh/hosts.yml` in the IDE home, each with a random marker, written fresh for every session (`pks-core::decoy`). An access is `FS-DECOY-READ` (HIGH), reported while the IDE runs through an inotify watch (`pks-sandbox::linux::watch`, `IN_OPEN` and `IN_ACCESS`), once per decoy. The finding names the decoy, never its marker. Tests: 5 unit tests in `pks-core::decoy`, and 2 real-sandbox tests (a read inside the sandbox is seen on the host; a session that reads no decoy reports none). Limit: the watch covers files the sandbox opens; a decoy the IDE copies elsewhere is not tracked, and the decoys hold no real secret (a copy is worth nothing to an attacker).
10.7. [x] `WS-SECRET-WRITTEN` (HIGH) for secrets the sandbox wrote. Two places are scanned at exit: files added or changed in the repo since the snapshot (found with a temporary git index, ignored files excluded), and the staged copies of protected and watched paths. Kinds: private key headers, AWS access key IDs (`AKIA`, `ASIA`), GitHub tokens (six documented prefixes), and a copy of one of our decoys. The finding names the file, the first line and the kind; the value is never printed or logged. Tests: 10 unit tests in `pks-scan::secrets`, 6 in `pks-scan::staged`, 1 in `pks-core::snapshot`, and a real-sandbox test (a token written to a repo file and to a staged `.npmrc` is reported, value not shown).

**Done when:** PRD scenarios 3, 4 and 8 pass.

Status of that line (2026-11-21):
- Scenario 8 (`rm -rf src/`: `WS-MASS-DELETE`, `restore` recovers): [x] in the real sandbox (`a_mass_delete_inside_the_sandbox_is_found_and_restored`).
- Scenario 3 (a README injection enables auto-approve: write staged, CRITICAL alert, IDE paused): [~] the write is staged and the CRITICAL finding is raised (`scenario_3_enabling_auto_approve_is_staged_and_critical`). **"IDE paused" is not done: pausing is Phase 11 (11.5).** The finding is raised when the IDE exits, not live.
- Scenario 4 (the agent creates a test-on-save hook: works in-session; user approves it in review): [~] the hook works in-session, is staged, and is CRITICAL (`scenario_4_a_new_command_hook_is_staged_and_critical`). **"User approves it in review" is not done: `pumpkin-shell review` is Phase 11 (11.6).**
- Not yet run: the whole `pumpkin-shell ide` flow with a real IDE (snapshot line, decoys, staged mounts, exit report). The pieces are tested in the real sandbox; the glue in `ide.rs` is only compiled and linted. A run with the user is planned.

---

## Phase 11: Notifications and review

**Goal:** the user sees what happened and can approve, resume or kill. Adds crate `pks-detect`.

11.1. Severity engine routing: INFO/NOTICE → log and summary; WARN → `watch`; HIGH → `notify-send`; CRITICAL → webhook plus configured action.
11.2. Deduplication by rule + target; at most one desktop notification per 10 s.
11.3. `pumpkin-shell watch`.
11.4. Webhook output (Slack, Discord, plain JSON).
11.5. Pause with SIGSTOP; `resume` and `kill`.
11.6. `pumpkin-shell review`: blocks, staged writes to approve/reject, watched-file diff, quarantined files, restore command.
11.7. `allow` and `allow-write` commands. Every block message names the policy line that would allow it.

Status (2026-11-21): 11.1, 11.2, 11.3, 11.5, 11.6 (staged writes), 11.7 done with tests. 11.4 (webhook) is deferred: DECISIONS Q7, option (c). 11.6 does not yet list the watched-file diff or quarantined files, or print a restore hint.

**Done when:**
- [x] Reading a decoy file shows a desktop alert. Checked 2026-11-21 on this machine with VS Code in the sandbox: `cat ~/.aws/credentials` in the sandbox terminal gave a desktop "[High] FS-DECOY-READ" popup, and the session log has the matching record.
- [x] A CRITICAL finding pauses Kiro until `resume`. Checked 2026-11-21 with VS Code in the sandbox: writing `chat.tools.autoApprove: true` to `.vscode/settings.json` gave a desktop "[Critical] WS-AUTOAPPROVE" popup, the session paused, and all 21 processes in the sandbox tree were in state T.

**Note:** Kiro itself was not run for these checks. VS Code (Code-OSS) was used. Kiro uses the same launch path (`ide kiro`), so a Kiro run is still to do when there is time. It is not blocking.

---

## Phase 12: Brokers
**Goal:** the host-side actions the sandbox may request but not perform.
12.1. URL-open broker: the sandbox's `xdg-open` forwards to the host browser. Built: the host asks in a desktop popup (Open, Copy link, or Deny).
12.2. OAuth callback relay back to the sandboxed IDE on loopback. Built: host port 127.0.0.1:3128 is passed to the IDE's listener on the same port. Kiro sign-in checked by hand on 2026-11-21.
12.3. `git push` approval: prompt shows remote and branch. Built: desktop popup with Push or Deny. A forced push or other refused form raises a blocked warning.
Extra, not in the original list: clipboard copy out and paste in, each after a desktop popup; decisions written to the session log (rule, origin or remote and branch, verdict; never a full URL or copied text). Recorded in DECISIONS.
**Done when:** PRD scenarios 2 (Kiro sign-in) and 12 (`git push` prompt) pass.
- [x] Scenario 2 (Kiro sign-in): checked by hand 2026-11-21, with a real Kiro login.
- [x] Scenario 12 (`git push` prompt): checked by hand 2026-11-21 in the Kiro terminal: `git push origin main` gave a Push popup and pushed; `git push --force origin main` was blocked with a warning popup.

**Not verified yet:** the Windows CI job (the code is Linux-only in this phase).

---

## Phase 13: Code-OSS adapter, VS Code, Cursor, Windsurf (deferred: after first release)

**Goal:** one adapter that covers Kiro, VS Code, Cursor and Windsurf. Adds crate `pks-ide` and `profiles/`.

13.1. Code-OSS adapter: shared layout of settings, extensions and user data.
13.2. Profiles in `profiles/*.toml`: paths, exact domains, env keys per IDE. [x] Kiro network profile (`profiles/kiro.toml`, built into the binary, 2026-11-23). Paths and env keys, and the VS Code, Cursor and Windsurf profiles, are not done.
13.3. `pumpkin-shell ide import <ide>`: settings and extensions, never tokens.
13.4. `ide code`, `ide cursor`, `ide windsurf`.
13.5. Tag release **Linux v0.5**.

**Done when:** all four IDEs run under Pumpkin-Shell. Cursor and Windsurf must be installed first (not on this machine yet).

---

## Phase 14: npm and PyPI mirror

**Goal:** safe package installs without breaking them. Adds crate `pks-registry`.

14.1. Local mirror over plain HTTP inside the sandbox; rustls upstream. Direct registry connections blocked (`REG-DIRECT-BYPASS`).
14.2. 72-hour version cooldown: hide newer versions from npm packuments and the PyPI simple index (`REG-COOLDOWN`). Lockfile pinned to a too-new version is blocked with an explanation (`REG-TOO-NEW`).
14.3. Packages whose first release is under 30 days old are blocked; a 404 logs `REG-HALLUCINATED`.
14.4. OSV.dev `MAL-` lookups with a cache (`REG-MALWARE`). If OSV is unreachable, allow only packages ≥ 30 days old.
14.5. Typosquat check on normalized names (PEP 503, npm scopes): distance 1 for names ≥ 5 chars, 2 for ≥ 10 (`REG-TYPOSQUAT`).
14.6. Verify tarballs and wheels against `dist.integrity` / sha256 (`REG-INTEGRITY`).
14.7. `npm_config_ignore_scripts=true` by default; list packages with `hasInstallScript` in the session summary.
14.8. Clients: npm, pnpm, yarn, bun, pip, uv, poetry.

**Done when:**
- [x] PRD scenario 5 (2-hour-old version with postinstall): accepted by the user as covered by the mirror-level tests, not a real package under 72 hours (DECISIONS, 2026-11-21).
- [x] False-positive benchmark on the top 1,000 packages is recorded (DECISIONS, 2026-11-21).
- [x] Clients: npm, pip (tests `npm_installs_a_real_package_through_the_mirror_and_direct_access_is_refused`, `pip_installs_a_real_package_through_the_mirror`), and pnpm, yarn, bun, poetry, uv (tests `*_through_the_mirror` in `crates/pks-cli/tests/sandbox.rs`). Pins and settings in DECISIONS, 2026-11-21.

---

## Phase 15: Linux exec/connect auditing

**Goal:** see every process and connection the sandbox makes.

15.1. Host-side seccomp user-notification supervisor for `execve` and `connect`.
15.2. Rules `EXEC-AGENT-YOLO`, `EXEC-DESTRUCTIVE`, `EXEC-RECON`, `NET-DIRECT-CONNECT` (with fix hint).
15.3. Fail closed: if the supervisor dies, kill the session and raise `SBX-MONITOR-LOST`.

**Done when:**
- [x] PRD scenario 7 (`NET-DIRECT-CONNECT`, hint `host_ports = [5432]`): test `scenario_7_a_direct_connection_to_a_host_port_gets_the_host_ports_hint`.
- [x] PRD scenario 9 (`terraform destroy`, HIGH, not blocked): test `scenario_9_terraform_destroy_is_reported_and_is_not_blocked`.
- [x] Killing the monitor kills the session: test `a_failing_monitor_is_reported_and_ends_the_sandbox`; no monitor, no start: `the_sandbox_does_not_start_without_its_monitor`.
- [x] Steps 15.1 to 15.3 each have tests (see DECISIONS, 2026-11-22).

---

## Phase 16: Windows enforcement (deferred: after first release; planned 2026-12-02, split into 16a and 16b)

**Goal:** `pumpkin-shell ide kiro .` on Windows, using what Phase 6 learned.

**Status (2026-12-02): planning.** Blockers are cleared: Phase 6 is done (PR #40), Q2 (admin install) and Q5 (a Windows machine) are answered yes. Work starts on branch `phase-16-windows-enforcement`. Each step below ends with a test; a step is not done until its test runs on this PC or on `windows-latest` CI.

16.0. Plan and decisions. Answer Q2 and Q5 in DECISIONS. Signing: a self-signed certificate for test builds only; the release certificate is decided later (DECISIONS 2026-12-02 on signing and SignPath). Test: this section and the DECISIONS entry exist.
16.1. Vet the `windows` crate (windows-rs) for its latest stable version, CVEs, license and maintenance, and record it in DECISIONS. Add the Windows `SandboxBackend` implementation behind `#[cfg(target_os = "windows")]` in `pks-sandbox`. Test: the Windows CI job builds it and runs its unit tests.
16.2. Sandbox user and service. The installer (admin, once) creates `pks-sandbox` with no admin rights and registers `Pumpkin-Shell Service` (LocalSystem). Install and uninstall are repeatable. Test: install twice, uninstall, and the user and service are gone; run on this PC.
16.3. Repo access. At session start the service grants `pks-sandbox` modify rights on the repo and sets `safe.directory` in the sandbox user's gitconfig; at session end it revokes the grant and resets ownership. A crash is repaired when the service next starts. Test: on a temporary repo, the sandbox user can commit; after the session it cannot write; a killed session is cleaned up at the next start.
16.4. Deny-write ACEs on protected paths (`.git/hooks`, `.kiro/hooks`, `.kiro/settings`, and the rest of the PRD list). Test: the sandbox user can read these paths and cannot write or delete them.
16.5. Network. WFP filters keyed to the `pks-sandbox` SID allow only the loopback proxy port and block everything else, DNS included. The Phase 6 firewall rules were a stand-in and are replaced. Test: a direct `curl` fails, the proxy port answers, DNS fails, and each blocked attempt raises NET-DIRECT-CONNECT.
16.6. Process lifetime and escapes. The Job Object kills the normal tree. At session end the service kills every `pks-sandbox` process and removes the scheduled tasks, Run keys and startup items the session created (`WIN-PERSIST`). This step also closes the scheduled-task check left open in Phase 6: a task that runs as `pks-sandbox` must be blocked from the internet and removed afterwards. Test: WMI, a scheduled task (run by the service, so it does not depend on the batch-logon right), and cleanup at session end.
16.7. Kiro on Windows. Find the cause of the exit with code 1 under `pks-sandbox` (the original install under the user profile; the copy in Phase 6 worked), then run `ide kiro .` through the Windows backend. Test: Kiro's sign-in screen shows as `pks-sandbox`, and the Phase 6 checks still pass through the real launcher.
16.8. `doctor` Windows checks (service, sandbox user, WFP, Job Object) and PRD scenario 10 on Windows. Test: `doctor` reports PASS on a correct install and FAIL with a fix line on a broken one.

**Done when:** `pumpkin-shell ide kiro .` works on Windows, the escape checks of 16.4 to 16.6 pass, and PRD scenario 10 passes.

**Progress (16b, 2026-12-03):** 16.5 done (loopback TCP permit; the accept-layer owner check is still open, DECISIONS 2026-12-03). 16.6 done (process, scheduled-task and Run-key cleanup at session end). 16.7 done on this PC: Kiro runs as `pks-sandbox` from Program Files, signs in, shows the sandbox title, and its chat answers. Settings folder with updates off. Closing the window cleaned up (checked live: no Kiro processes, no repo or settings access, no listeners). 16.8 done in part: `doctor` reports the account, the service and the Kiro copy on Windows (PASS live; the FAIL cases are unit-tested, not run live). The network-filter check is a WARN by design. `windows install` and `windows uninstall` set up and remove the whole sandbox; install was run live twice, uninstall was not run live. Still open for the Done-when list: PRD scenario 10 (schtasks and WMI process create, flagged and removed at exit) has no end-to-end run on this PC, and the accept-layer loopback rule is open.

**Progress (16a):** 16.0 done (plan, DECISIONS). 16.1 done (crate vetted). 16.2 done (sandbox account; real install done on this PC). 16.2b done (the `Pumpkin-Shell Service`: install from Program Files, start, stop, status, uninstall; tests pass elevated; DECISIONS 2026-12-02). 16.3 in progress: part 1 done (`windows/repo.rs`: grant and revoke of the account's inheritable Modify entry, keeping other entries; 3 tests pass elevated, checked with icacls). Part 2 done (`windows/pipe.rs`: the request pipe `\\.\pipe\pumpkin-shell-service`, one line in (`GRANT <folder>` or `REVOKE <folder>`), `OK` or `ERR <reason>` out; only SYSTEM, Administrators and the owner account have access; a request is refused for a relative path, a drive root, a missing folder, a Windows or Program Files folder, or a control character; 3 tests pass elevated, including a real round trip). Part 3 done: the running service serves the pipe (`service install` passes the installing account's SID as the owner; the service host runs the pipe loop and stops it cleanly). Tested elevated: the running service answers a grant and a revoke on a throwaway folder, and stops. 16.4 done: `windows/protected.rs` lists the PRD's protected paths (git hooks and config, `.envrc`, `.yarnrc.yml`, `.npmrc`, `.vscode`, `.cursor`, `.windsurf`, `.kiro/settings`, `.kiro/hooks`, `.mcp.json`, `pumpkin-shell.toml`). A grant denies write to every protected path that exists (deny entry, inherited to children, read still allowed); a revoke removes those denies. Test (elevated, as the real sandbox account via a stored-password logon and impersonation): the sandbox account writes ordinary repo files, cannot write into `.kiro/hooks`, can read it, and cannot write after the revoke. Limit: protected paths that do not exist yet are not covered. 16.3 done: ownership reset (`windows/owner.rs`: on revoke, every file and folder under the repo owned by the sandbox account goes back to the installing account; links are not followed; enables SeRestorePrivilege), and crash repair (`windows/grant_log.rs` and `pipe::repair`: the grant is recorded before it is applied, the record sits beside the service binary, and the service repairs leftover grants when it starts). Tests (elevated, as the real sandbox account): a revoke gives the sandbox's file back to the owner and removes access; a repair after a simulated crash does the same. Moved to 16b with the Windows launch, where they are used: the host's session start and end calls, and `safe.directory` (passed to the sandbox process by its environment). (the Windows `ide kiro` path, part of 16b), ownership reset, the crash repair at service start, and `safe.directory` (passed to the sandbox process by its environment, in 16b). 16.4 (deny rules on protected paths) is open. PR 1 opens after 16.4.

16.2b. **Service.** `pumpkin-shell windows service install|uninstall` (administrator) registers `PumpkinShellService` as a LocalSystem service with manual start. The service host (`pumpkin-shell windows service-host`, started only by the Windows Service Control Manager) reports START_PENDING, RUNNING and STOPPED, and answers stop requests. Tests: install, start, query RUNNING, stop, query STOPPED, uninstall, all from an administrator shell on this PC; install twice is refused cleanly; uninstall removes it.

**Split (user decision 2026-12-02, PRD §12 rows 14a and 14b):**
- **Phase 16a, PR 1 of 2** (branch `phase-16a-windows-service`): steps 16.0 to 16.4. Sandbox user and service, repo access, protected paths. Done when the repo is writable only during a session, protected paths are read-only to `pks-sandbox`, and install and uninstall repeat safely.
- **Phase 16b, PR 2 of 2** (branch `phase-16b-windows-kiro`, cut from `main` after PR 1 merges): steps 16.5 to 16.8. Network, process lifetime and escapes, Kiro on Windows, `doctor`. Done when `pumpkin-shell ide kiro .` works on Windows and PRD scenario 10 passes.

**Blocked by:** none now (Phase 6 done; Q2 and Q5 answered).

---

## Phase 16c: Windows close-out (branch `phase-16c-windows-closeout`)

**Goal:** PRD scenario 10 passes on Windows, and the open 16b items are checked or decided. Phase 16 becomes `done` when this phase's Done-when list passes.

16c.1. The session end reports what it removed: each process of the sandbox account, scheduled task, Run value and Startup file. The host writes one WIN-PERSIST (HIGH) finding per item to the signed log and prints it. Test: `pipe::session_end_reply_tests` and `ide::windows::tests` (unit, run); `windows_tasks.rs` checks the report (elevated, not run yet). Status: done. Unit tests pass, and the elevated tests in `windows_tasks.rs`, `windows_autostart.rs` and `windows_processes.rs` pass (2026-12-04).
16c.2. Scenario 10 on this PC, from a Kiro session as `pks-sandbox`: a process started by WMI `Win32_Process.Create` and a scheduled task registered with `schtasks` each cannot reach the internet, each is listed as WIN-PERSIST, and both are gone when the window closes. Record the commands and results in `docs/poc/windows-kiro.md`. Status: done 2026-12-04. WMI escape blocked and flagged, and the sleeping process removed at close. The scheduled-task part: a task run as the sandbox account never starts, because the account lacks the "Log on as a batch job" right (test `windows_task_network`, elevated; recorded in `docs/poc/windows-kiro.md` and DECISIONS 2026-12-04). The firewall for the account's processes is tested by `windows_network`.
16c.3. No false positives: a normal close of Kiro (no escapes) writes no WIN-PERSIST finding. Kiro's own children should be ended by the job before the cleanup runs. Test: a normal session, then `pumpkin-shell watch` or the signed log shows none. Status: done 2026-12-04. A clean session (no escape commands) wrote no WIN-PERSIST records. Session `99835d94ef2985d6b66e21b10b863de1`.
16c.4. Live chat check on a fresh session (open item from 16b). Status: done 2026-12-04. The user ran a sandboxed Kiro session, and the agent answered in chat.
16c.5. `doctor` FAIL lines checked live: stop the service, check that each FAIL line and fix matches the report, start the service again. Status: done 2026-12-04, passed (see `docs/poc/windows-kiro.md`).
16c.6. Loopback rule: keep the wide rule as accepted in PRD section 11, or try the narrower WFP experiment. Status: decided 2026-12-04. The wide loopback rule is kept for the preview. Two accept-layer attempts did not block the sandbox (DECISIONS 2026-12-04); the narrow rule is parked, with a note on how to reopen it.

**Done when:**
- Scenario 10 passes on Windows, with 16c.2 and 16c.3 recorded in `docs/poc/windows-kiro.md`.
- The live chat check (16c.4) and the live `doctor` FAIL check (16c.5) are recorded.
- The loopback decision (16c.6) is recorded in `docs/DECISIONS.md`.

**Blocked by:** an administrator shell on this PC for 16c.2 and 16c.5; the user's decision for 16c.6.

---

## Phase 17: Windows parity (deferred: after first release; split into 17a to 17e on 2026-12-03, see below)

**Goal:** every Linux feature also works on Windows.

17.1. Proxy settings for the sandbox user (system proxy and `HTTP(S)_PROXY`).
17.2. Named-pipe brokers restricted to the service and sandbox user.
17.3. Toast notifications.
17.4. ETW process auditing and WFP audit events.
17.5. `ReadDirectoryChangesW` watcher.
17.6. Pause by suspending the job's processes.

**Done when:** all 12 PRD acceptance scenarios pass on Windows.

---

## Phase 18: v1.0 release (first release: Linux, Kiro)

**Goal:** a signed, installable Linux product with Kiro, with honest public claims.

18.1. Signed deb and rpm (cosign + SLSA provenance). Signed MSI and service (Authenticode) come after the first release.
18.2. AppArmor profile and guidance for Ubuntu 24.04+.
18.3. Public threat model and known-risks page (PRD §11).
18.4. Published escape corpus with "N/N pass on corpus vX" results.
18.5. `cargo vet` added to CI.

**Done when:**
- Install to a protected Kiro session takes under 5 minutes on Ubuntu 24.04.
- 100% of the escape corpus passes on Linux.

---

## Phase 19: Local dashboard (after the first release)

**Goal:** a live, read-only page on this machine that shows what the sandbox is doing and whether the logs are intact (PRD FR-DASH).

19.1. PRD FR-DASH and this entry (done 2026-11-22).
19.2 (done). Session index: list sessions, read each signed log, check it with the `log verify` code, and build a summary (pure functions, unit-tested on fixture logs).
19.3. Loopback HTTP server: `pumpkin-shell dashboard [--port]`. Refuses a non-loopback bind. GET only. Refuses any `Host` header other than the loopback names.
19.4. Live page: one HTML file with inline script and style, polling a JSON endpoint every 2 seconds. No external resource.
19.5. Tests: loopback bind enforced; non-GET refused; bad Host refused; summary matches a fixture log; the page contains no `http(s)://` URL other than the local one.

**Done when:**
- A finding from a running session appears on the page within 3 seconds.
- The page loads with the network disabled.
- A tampered log shows as failed on the page.

**Blocked by:** nothing. No new crates; the HTTP handling uses the standard library, like the mirror server.

---

## Rules for working through phases

- Each phase is built on its own branch, fully tested, and delivered as exactly one PR. The user reviews it. **Never merge a PR without the user's explicit permission for that PR.** Full rules: "One phase, one PR" in `.kiro/steering/organization.md`.
- A phase becomes `done` only after the user merges its PR. While waiting, its status is `in-review (PR #<n>)`.
- Start a phase only when the previous phase (in number order) is `done`, except the deferred phases (6, 13, 16, 17), which are skipped until after the first release.
- Before a phase starts, check its **Blocked by** line and resolve or ask about each open question.
- Every phase ends with tests and a runnable demo (`tech.md`).
- When a phase finishes: set its status to `done`, record decisions in `DECISIONS.md`, and save an LTM checkpoint: `python3 ltm/bin/ltm.py checkpoint --summary "Phase N done: <name>"`.
- If scope changes, edit the PRD first, then this file.

## Phase 20: Publish a sandbox port to the host (after 1.0.3)

**Goal:** a server the agent starts inside the sandbox can be opened in the host browser, safely. PRD FR-PUB.

**Blocked by:** none. Approved 2026-11-23.

**Status (1.0.4):** 20.2, 20.4 and the log and banner parts of 20.5 are built and tested, including a real sandbox test (a server inside the sandbox answers a host connection through the published port). 20.1 detection by polling is built and tested (`pks-detect::ports`), but not yet wired into the launcher; wiring comes with 20.3. Not built: 20.3 (zenity popup), 20.5 dashboard list of shares, 20.6 doctor check, and 20.8 popup security tests. Status: `in-progress` on branch `phase-20-publish-prompt`.

20.1. Port detection by polling. The host supervisor reads the sandbox's TCP listen table every 2 seconds (`/proc/<pid>/net/tcp` for processes in the sandbox) and reports new loopback listeners. Test: a server started in the sandbox is reported within 3 seconds; a port that is closed before the next poll is not reported; no port is opened by detection alone. Seccomp `bind` notify is not built in this phase (DECISIONS 2026-11-24).
20.2. `--publish <port>` on `kiro` and `ide`. The host relay listens on host `127.0.0.1:<port>` only, and forwards to sandbox `127.0.0.1:<port>` through the existing relay socket. Test: a request to the host port reaches a server in the sandbox; a request to any other port is refused.
20.3. Popup for a detected port (zenity, host side): "Your app started a local preview on port <port>. Open it?" with Open Preview and Deny (default Deny). Open Preview starts the relay at once, with no restart. Test: Deny leaves the port closed; Open Preview makes the port reachable from the host within 1 second; closing the popup counts as Deny; the port number is validated (integer, 1024 to 65535) before it is shown or used.
20.3a. Limits on the popup (security hardening). A share closes when its server stops, and a server that starts again is asked about again. A denied port is not offered again in the session. At most 8 popups per session, shown one at a time, and the polling never waits for a popup. `--no-publish-prompt` turns the popup off. Test: the host port refuses connections after its server stops; a denied port is not queued again; the 9th new port gets no popup.
20.4. Close shares at session end. Test: the host port is closed after the session.
20.5. Log entries (`layer = "pub"`) and display in the banner and dashboard. Test: `log verify` passes; the dashboard lists the share. **Built:** each session card lists its ports and their state (`shared`, `ended`, `closed`, `denied`, `not shared`, `error`, `limit reached`), from the `pub` records. The banner is printed once at startup, so shares that change later are printed as lines in the terminal. Tests: `a_share_shows_its_last_state_in_its_session`, `the_snapshot_lists_the_shares_of_each_session`.
20.6. `doctor` reports whether the port popup can work: zenity installed and a desktop (`DISPLAY`). Warns, does not fail, when either is missing. **Built:** `checks::popup_check`, a PATH lookup for zenity (no window is opened). Test: `the_port_popup_needs_zenity_and_a_desktop`; checked by hand with and without `DISPLAY`. The bind-notify check in the old text is dropped: detection uses polling (DECISIONS 2026-11-24).
20.7. README: how to share a port, and the browser-profile advice. **Built:** the README section now describes the popup, its limits, `--publish`, `--no-publish-prompt` and the dashboard. The profile command was run on this machine with Google Chrome (`--user-data-dir`, a new empty folder, `--headless --dump-dom` against a local server); the `--app` form was not tested, since no window could be checked here, so the README does not use it.
20.8. Security tests for the popup path: a sandbox process cannot open a host port by itself; a port the sandbox binds to 0.0.0.0 is still relayed only to host 127.0.0.1; a second port needs its own approval; a sandbox process that writes a fake port name into a file does not change what the popup shows. **Built:** four tests in `ide::sharing_tests`: `a_sandbox_process_cannot_open_a_host_port_by_itself`, `an_approved_share_listens_on_loopback_only` (also checks the machine's own outside address is refused), `a_second_port_needs_its_own_approval`, `the_popup_text_is_built_from_the_port_number_only`. Two deliberate breaks were each caught: a share bound to 0.0.0.0, and a host listener opened on detection.

**Done when:** a game started by the agent in the sandbox opens at `http://127.0.0.1:<port>/` on the host after approval, nothing else is reachable, and the share ends with the session.

---

## Phase 21: Windows free distribution (zip, hash, Sigstore, PowerShell install, Scoop)

**Goal:** a free, checkable way to install the Windows `pumpkin-shell.exe` from GitHub Releases, with an honest README. This does not make the Windows sandbox work: `kiro` and `doctor` still stop with "Linux-only until Phase 16". What CI checks on `windows-latest` today: the whole workspace builds and its tests pass, and `scan --ci` runs on two fixtures. Other commands on Windows are not checked.

21.1. Release workflow builds `pumpkin-shell_windows_x86_64.zip` (exe, LICENSE, README) on `windows-latest`, checks the tag against `Cargo.toml`, and adds it to the cosign signing, the SLSA subjects and a `.sha256` file.
21.2. `packaging/windows/install.ps1`: downloads the zip and its `.sha256`, checks the hash (fail closed), checks the Sigstore bundle when `cosign` is installed, asks before changing the user PATH, installs to `%LOCALAPPDATA%\Programs\Pumpkin-Shell` with no admin rights. `-Uninstall` undoes it. `-Source <folder>` installs from a folder of already downloaded files.
21.3. Scoop manifest. **Blocked:** a manifest needs the real hash of a published zip. It is added after the first Windows release, from that release's `.sha256`.
21.4. README: Windows install section, what works on Windows, how to check the download, and a plain statement that Windows shows a SmartScreen warning for an unsigned download and that Smart App Control can block it.

**Done when:**
- The install script refuses a zip whose hash does not match, tested.
- The install script installs from a folder, refuses unexpected zip entries, adds and removes the PATH entry (restored exactly), and runs the installed exe, tested on this machine with a stand-in exe.
- The real `pumpkin-shell.exe` runs on this PC: built with the MSVC Build Tools (2026-12-02), `--version` prints `pumpkin-shell 1.0.5`, `scan --ci` passes the clean fixture and fails the hidden-Unicode fixture with exit 1, and `kiro` refuses with exit 2 and no sandbox banner. Checked 2026-12-02. The installer has not yet been run against the real zip (only a stand-in exe); that needs a release.
- Found and fixed on this run: on Windows, `kiro .` printed a banner that claimed "Sandbox on" and started the dashboard server before refusing. The Windows path now refuses first. Test: `kiro_on_windows_refuses_without_claiming_a_sandbox_or_starting_a_dashboard`.
- Found and fixed on this run: gating the Windows path left banner, picker and background-dashboard code unused on Windows. Those items are now Linux-only (`#[cfg(target_os = "linux")]`), so `clippy -D warnings` passes on Windows.
- The release workflow is checked on a real tag (needs the user's go-ahead: a tag publishes a release).
- CI is green on both runners.

**Not verified until a release is made:** the Windows job in `release.yml`, the cosign check of the zip, and the Scoop manifest.

---

## Windows phases 17a to 17e, and 22 (planned 2026-12-03)

These replace the single Phase 17 for Windows. Order and rules: `.kiro/steering/organization.md`, "Windows build order". Each phase is one branch and one PR, and starts after the previous one is merged. Every phase must pass the Linux tests unchanged, and its Windows checks must run on Windows, with the escape corpus tests for that area run on Windows.

**First Windows release: three phases (decided 2026-12-04, approved by the user).** The first Windows release is cut to three phases, run in this order. Each is one branch and one PR. The next phase starts after the previous PR is merged.

1. **Phase 16c, close-out.** Branch `phase-16c-windows-closeout`. PRD scenario 10 on Windows, the live checks, and the loopback decision recorded (the wide rule is kept, see DECISIONS 2026-12-04).
2. **Phases 17a and 17e, brokers and published ports.** Branch `phase-17a-windows-brokers`, one PR for both. Covers URL open and the sign-in run, the broker refusal test, broker logging, and the approval popup and `--publish` on the per-port block (17e.1 is done). Git push and copy-link stay refused on Windows with a clear message until a later release.
3. **Phases 21 and 22, release and verification.** The release tag check and the verification, limited to the claimed set below.

Deferred until after the first Windows release: 17b (decoys, staged writes, mass delete), 17c (monitor and `host_ports`), and the rest of 17d (toasts, pause, resume, kill, watch, folder picker). The dashboard start is already built and stays in.

Claimed on Windows in the first release: the sandbox account, the file and network limits from Phase 16b, sign-in and link opening, published ports with approval, and the dashboard start. Not claimed on Windows in that release: decoys, staged writes and review, the process and network monitor, pause and kill, and the scenarios that depend on them. The release notes must say so.

Decided by the user (2026-12-04): Windows 10 and Windows 11 both go in the first release. This PC runs Windows 11 only, so Windows 10 checks need another machine or a VM. Open, not decided yet: the 1.0.6 release-tag decision for Phase 21.

**Phase 17a: Windows brokers.** Goal: URL open and the OAuth callback work on Windows, through named pipes limited to the service and the sandbox account (PRD 6.2). Git push approval is deferred (see the first-release block above). Done when: PRD scenario 2 (sign-in callback) passes on Windows, and the broker pipes refuse every other account. Scenario 12 (git push prompt) is not part of the first Windows release.

**Phase 17b: Windows workspace integrity.** Deferred until after the first Windows release (cut 2026-12-04). Goal: protected paths are staged and reviewed, not only write-denied, and the decoy and mass-delete checks run on Windows. Connects the shared code in `pks-core` (decoy, workspace, snapshot) and `pks-scan` (staged review, secrets). Done when: PRD scenarios 3, 4, 6 (decoy part) and 8 pass on Windows.

**Phase 17c: Windows network and process monitor.** Deferred until after the first Windows release (cut 2026-12-04). Goal: WFP audit events and ETW process events feed the same rules as Linux (NET-DIRECT-CONNECT, EXEC rules), the unknown-host ask prompt works, and `host_ports` works. Done when: PRD scenarios 5, 7 and 9 pass on Windows.

**Phase 17d: Windows alerts and control.** Deferred until after the first Windows release (cut 2026-12-04). The dashboard start (built 2026-12-04) stays in the first release. Goal: toast notifications, pause (suspend the job's processes), `resume`, `kill`, `watch`, the dashboard start in the background, and a folder picker. Done when: a decoy read shows a toast, a CRITICAL finding pauses Kiro, and `resume` and `kill` work on a Windows session.

**Phase 17e: Windows published ports (branch `phase-17a-windows-brokers`, started 2026-12-04).** Goal: a server the agent starts inside the sandbox is not reachable from the user's account until the user approves it, as on Linux (PRD FR-PUB). The user asked for it on 2026-12-04, after seeing a sandbox server reachable with no approval. Design, the dropped first attempt and the measurements: DECISIONS 2026-12-04 (per-port block). Done when: the 20.8 security tests pass on Windows.

- 17e.1 **Per-port block** (done). `network::block_port` and `unblock_port`. Elevated test `windows_publish_block`.
- 17e.2 **Detect listeners.** Status 2026-12-04: the reader (`windows::listeners::sandbox_listeners`) and the new-port watch (`PortWatch`) are built and unit-tested. Wiring them into the service, and the measured gap, are still open. Only ports from 1024 up are offered, and never the callback port 3128, as on Linux (`offerable`). The service lists the TCP listeners owned by processes of the sandbox account (`GetExtendedTcpTable`) at a short interval, and blocks each new port at once. Ignore ports below 1024, the callback port 3128, and the ports the Linux code ignores (read `ports_changed` in `ide.rs`; Kiro's own listeners must not raise a popup each). Measure the gap between listen and block.
- 17e.3 **Service requests.** New pipe requests to lift and restore a block, validated like the others. The block does not wait for the host.
- 17e.4 **Popup and `--publish`.** The host asks "Your app started a local preview on port N. Open it?", with Deny as the default. At most 8 popups per session. A denied port is not offered again. `--publish N` skips the popup. Yes lifts the block and opens the browser.
- 17e.5 **Close and log.** A share ends when its server stops or the session ends. Each share, denial and close goes to the signed log (`layer = "pub"`). The banner and the dashboard show active shares.
- 17e.6 **Security tests.** The Linux 20.8 tests, ported to Windows.

**Phase 22: Windows release verification.** Goal: the Windows release can be claimed. Escape corpus 100 percent on Windows, the claimed scenarios (first-release block above) run on Windows 10 and Windows 11, the Windows installer and release tag checked (Phase 21), and the ARM64 decision recorded. Done when: all of those are recorded in `docs/poc/` with the results.

## Phase 17a steps (branch `phase-17a-windows-brokers`, started 2026-12-04)

Reference: the Linux brokers (Phase 12): `pks-sandbox/src/linux/broker.rs` (protocol, handler trait), `pks-cli/src/broker.rs` (host prompt and actions), `pks-sandbox/src/linux/shim.rs` (the `xdg-open` and `git` wrappers).

What Windows already gives us (checked 2026-12-04):
- Kiro's sign-in redirect is `http://localhost:3128` with a listener inside the sandbox (DECISIONS 2026-11-19). On Windows the sandbox shares the host's loopback, and a user browser reaches a sandbox listener (`docs/poc/windows-kiro.md`). So the callback needs **no relay** on Windows. The Linux relay on 3128 is not needed here. Check it live in step 3.
- The sandbox cannot run the user's Python, but Program Files is readable (Python 3.14 is there).

Steps. Each step ends with its test. A step is not done until its test passes.

17a.1 **URL open (the sign-in link).** Kiro calls `ShellExecute` for the link. The sandbox account has no browser registered, so nothing happens. Build:
- A per-user handler for `http` and `https` in the sandbox profile (`HKU\<sandbox SID>\Software\Classes`), written by the service at session start, pointing to `pumpkin-shell.exe broker-open "%1"`.
- The `broker-open` subcommand (hidden, like `sandbox-callback`) sends one line to the host over the broker pipe, and waits for the answer.
- The broker pipe `\\.\pipe\pumpkin-shell-broker-<session>` is created by the host process (which runs as the user). Its ACL allows the user and the sandbox account only. Test: an elevated test shows another local account is refused.
- The host asks on the terminal (as on Linux) and opens the link with `ShellExecuteW` as the user, only on "allow". Decisions go to the session log.
Test: unit tests for the protocol (shared with Linux, `broker::parse`); elevated test for the pipe ACL; live: the Kiro sign-in link opens in the user's browser after the answer.

**Notes kept (17a):** (1) 17a.1b: a live refusal test for a second local account is still open (the access list is checked as text only). (2) 17a.1c: a request waits until the user answers in the terminal (no timeout yet). (3) Copy-link and git push are not on Windows yet (17a.3). (4) The scheduled-task run (scenario 10) and the narrow loopback rule are parked, not part of 17a.

17a.2 **Callback check.** After 17a.1, sign in. The browser redirects to `localhost:3128`, and the sandboxed Kiro receives it. Test: sign-in completes; Kiro shows the account; no relay process is used. Record in `docs/poc/windows-kiro.md`.

17a.3 **git push approval (deferred: not in the first Windows release, cut 2026-12-04).** The sandbox's `git` is a wrapper (a copy of `pumpkin-shell.exe` named `git.exe` in a folder placed first on the sandbox PATH). It asks the host to push. The host shows the remote and branch, and pushes with the user's git on "allow". Forced pushes are refused with a warning, as on Linux. Test: unit tests for the request parse and the refused forms; live scenario 12 (`git push` prompt in the Kiro terminal).

17a.4 **Log and dashboard.** Status 2026-12-04: the broker writes each open and push decision to the session log under layer `broker` (rules `BROKER-OPEN`, `BROKER-PUSH`, `BROKER-REFUSED`, as on Linux). Unit tests pass. The live `log verify` run after a real broker request is still open. Broker decisions go to the signed log under the same rule names as Linux (`REG-DIRECT-BYPASS` style IDs as used by Linux, see `broker.rs`). The dashboard shows them without changes. Test: `log verify` passes after a session with a broker request.

17a.5 **Refuse other accounts.** Elevated test: a second local account cannot connect to the broker pipe. This is the Done-when item "the broker pipes refuse every other account".

17a.6 **PR.** One PR for the phase. Checks: fmt, clippy with warnings denied, unit tests, `cargo deny`, `cargo audit`, and the elevated tests run in an administrator shell, with the results in the PR.
