# Phase 6: Windows proof of concept (Kiro as `pks-sandbox`)

Goal: prove the Windows design (separate user, Job Object, network filter by user)
before anything is built on it. PRD 6.2, PHASES Phase 6, steering `windows.md`.

Status: **not run yet.** Fill in the results section during the test.

## Before you start

- Windows 10 or 11 with an admin account (step 1 creates a user).
- Kiro installed for the normal user.
- Git for Windows.
- Rust from rustup (only needed later, to build Pumpkin-Shell).
- The repo: `git clone https://github.com/mazi3012/pumpkin-shell.git`
- Write down: Windows version, Kiro version, whether the machine is a VM.

Note: `scripts/poc/windows-kiro.ps1` does NOT exist in the repo. An older note in
DECISIONS said it did; it was never committed. The steps below are manual.

## Steps

### 1. Create the sandbox user (Phase 6.1)

In an admin PowerShell:

```powershell
net user pks-sandbox <a-long-random-password> /add
```

Expected: `The command completed successfully.` The user is not in the Administrators group.
Check: `net localgroup Administrators` does not list `pks-sandbox`.
Record the user's SID:

```powershell
whoami /user   # run as pks-sandbox, or:
(New-Object System.Security.Principal.NTAccount("pks-sandbox")).Translate([System.Security.Principal.SecurityIdentifier]).Value
```

### 2. Run Kiro as that user in a Job Object (Phase 6.2)

Open question for the meeting: which tool starts a process inside a Job Object with
kill-on-close, on this machine. No tool is chosen yet. Options to check:
a small test program written for this PoC, or an existing tool that sets a
job limit. Do not assume one; write down which one was used.

Expected: Kiro starts as `pks-sandbox`. Closing the job ends Kiro and its children.

### 3. Network: only the loopback proxy port (Phase 6.3)

Goal: traffic from the `pks-sandbox` SID may reach 127.0.0.1 on one stub port and nothing else.

Open question: whether Windows Firewall rules that match a local user are enough, or
whether WFP filters are needed. Check the current Windows documentation before
using a command. Record the exact command and its result.

Start a stub listener on 127.0.0.1:3128 (any small program is fine) for the test.

### 4. Escape tests (Phase 6.4)

Run these as `pks-sandbox` from inside the job:
- A direct internet request, for example `curl.exe -I https://example.com` (should fail).
- A process started through WMI (`Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{CommandLine="curl.exe -I https://example.com"}`). It must not reach the internet.
- A scheduled task that does the same (`schtasks /create`). It must not reach the internet, and cleanup must remove it.

### 5. Access to your files (Phase 6 done-when)

As `pks-sandbox`, try to read `C:\Users\<you>\.ssh`. It must be denied.

## Done when (from PHASES)

- Kiro runs as `pks-sandbox`.
- `C:\Users\<you>\.ssh` is denied.
- A direct `curl` fails.

## Results (fill in during the test)

| Check | Expected | Result | Notes |
|---|---|---|---|
| User created, not admin | yes | yes (2026-12-02) | SID S-1-5-21-3432604380-1312673838-929580696-1005. Enabled, password required, member of Users only. Not in Administrators. Created by `scripts/poc/windows-sandbox-user.ps1`, fixed by `windows-sandbox-user-fix.ps1` |
| Kiro starts as pks-sandbox | yes | yes, from a copy (2026-12-02) | Original install path exits with code 1 before any log is written. A copy at `C:\Users\Public\KiroCopy` starts and runs as pks-sandbox. Sign-in browser does not open (expected, no browser broker yet) |
| Job Object kills children on close | yes | yes (2026-12-02) | Tool: `scripts/poc/windows-job-launch.ps1` (CreateProcessWithLogonW suspended, AssignProcessToJobObject, KILL_ON_JOB_CLOSE). Closing the launcher killed `cmd` and its child `ping` |
| Loopback 127.0.0.1:3128 reachable | yes | | |
| Direct internet from Kiro shell | fails | no (2026-12-02) | `curl.exe -I https://example.com` returned 200 as pks-sandbox. Expected: the network filter (6.3) is not set up yet |
| WMI-started process: internet | fails | yes (2026-12-02) | `Win32_Process.Create` child: curl could not connect (`scripts/poc/windows-escape-tests.ps1`) |
| schtasks-started process: internet | fails | not proven | Task registered (S4U) but never ran: blank last result, no output. Likely cause: pks-sandbox lacks "Log on as a batch job". Needs admin to test |
| Cleanup removes the scheduled task | yes | | |
| `.ssh` read as pks-sandbox | denied | partly | `C:\Users\91840\.ssh` does not exist on this machine, so not tested as written. Proxy test on `.aws`: denied. Control on `C:\Users\Public`: listed normally. `cmd` prints "File Not Found" for a denied folder |

## Findings and open questions

- `Get-Credential` and `Start-Process -Credential` did not work well here. The Get-Credential dialog could hang unseen, and `Start-Process` returns no process handle for another user's process, so it cannot be put in a job. The launcher uses `CreateProcessWithLogonW` instead, which returns a full-access handle.
- `CreateProcessWithLogonW` returned error 3 (path not found) when the application path was left empty. Passing the full path to `cmd.exe` fixed it.
- Setting the desktop to `WinSta0\Default` made the program fail at start with `0xC0000142` (DLL init failed). Leaving the desktop empty fixed it.
- A `runas /profile` run created `C:\Users\pks-sandbox`. This did not fix the error 3, so the profile was not the cause.
- Closing the launcher kills the job. Process tree checked: `cmd` and its child `ping`.
- Scheduled-task escape check: not proven. Findings in order: (1) a task registered as interactive-only, which `schtasks` allows, never ran; (2) a task registered with `/np` or the PowerShell cmdlets failed with "Access denied" from the sandbox user; (3) the same registration failed from an admin window too. A batch-logon right was granted to `pks-sandbox` during the attempt (`scripts/poc/windows-batch-logon-right.ps1`). It did not help. It was removed on 2026-12-02 with `-Remove`, and the removal was verified in the security policy. The check moves to Phase 16, where a service owns task registration and cleanup.
- Firewall: rules `PKS sandbox block outbound IPv4` and `IPv6` were a Phase 6 stand-in. Replaced by WFP filters in Phase 16b step 16.5 (`crates/pks-sandbox/src/windows/network.rs`). The rules were removed in the Phase 16b cleanup, and `scripts/poc/windows-network-rules.ps1` was deleted.
- Kiro: the original install under the user profile exits with code 1 before writing a log. A copy under `C:\Users\Public\KiroCopy` runs as `pks-sandbox`. Cause of the original failure not found.
- Open: the Windows Firewall rule for `-LocalUser` must allow only 127.0.0.1 on the proxy port. Check the current Microsoft docs before using it.

## Phase 16b step 16.7: why the original install exits with code 1 (2026-12-02)

Probes run as `pks-sandbox` through CreateProcessWithLogonW (LOGON_WITH_PROFILE), elevated, and removed afterwards. Each probe waited up to 20 seconds.

| Case | Install path | Environment | Result |
|---|---|---|---|
| A | `C:\Users\91840\AppData\Local\Programs\Kiro` (original) | owner's (inherited) | exit 1 after 150 ms |
| B | same | sandbox profile (APPDATA, LOCALAPPDATA, USERPROFILE, TEMP set) | exit 1 after 89 ms |
| C | `C:\Users\Public\KiroCopy` (copy of the same files) | owner's | still running after 20 s |
| D | original, with `--user-data-dir` in the sandbox profile | sandbox profile | exit 1 after 76 ms |
| E | `C:\Users\91840\AppData\Local\Programs\KiroProbe` (copy made inside the owner's profile, with the same `Users`/`Authenticated Users` RX grants as the original) | sandbox profile | exit 1 after 517 ms |
| F | as E, with `--enable-logging=file` | sandbox profile | exit 1 after 152 ms; Chromium wrote no log |

What the probes rule out:
- The environment (case B). The original also exits with the sandbox environment.
- The user-data folder and a running instance: the owner's Kiro was running from the original path, but case E uses a different path and still exits.
- The file contents: the original and the copy differ only in generated Node compile-cache files under `resources\app\node-compile-cache`.
- Permissions on the install folder: E has the same grants as the original.
- Windows crash reports: none for Kiro in the Application log. The exit is a normal exit with code 1.

What the probes show:
- The copy under `C:\Users\Public` runs. A copy under the owner's profile exits, even with the same grants and file contents.
- The exit happens before Chromium starts logging (case F), so Kiro quits during its earliest startup code.

Not known yet: the check that makes Kiro quit. The next step is to find it, or to choose a different install location.

### Result: Kiro under Program Files (2026-12-02)

A copy of the real install (7,224 files) made by `copy_ide` into `C:\Program Files\PKS-Test-kiro-real\Kiro` was started as `pks-sandbox` (CreateProcessWithLogonW, the same environment as case A). Kiro was still running after 20 seconds. The test copy was removed afterwards, and its child processes and files were removed with the elevated clean-up.

This fixes the sandboxed install location: the IDE runs from `C:\Program Files`, not from the user's profile.

## Phase 16c: PRD scenario 10 and the close-out checks (2026-12-04)

Run on this PC (laptop-dpn0php4) with the service and the Kiro copy reinstalled from branch `phase-16c-windows-closeout` (commit `114ca3d` or later). Script: `scripts/poc/windows-scenario10.ps1` (run mode, then `-Check`).

How the test ran: `pumpkin-shell kiro` opened a real session (Kiro as `pks-sandbox`, in its Program Files copy). The escape commands were started as `pks-sandbox` from a separate launcher with `CreateProcessWithLogonW` and no job, so the processes they start are outside the session's job, which is what scenario 10 needs. The commands were not typed into Kiro's own terminal, so that path is not covered by this run.

| Check | Expected | Result |
|---|---|---|
| S1 direct curl, no proxy | fails | BLOCKED (curl exit 7, connection refused) |
| S2 curl started by WMI `Win32_Process.Create` | fails | BLOCKED (curl exit 7) |
| S2 `cmd` and `ping` started by WMI | flagged, removed when the window closes | flagged as WIN-PERSIST: `cmd.exe` (started by `WmiPrvSE.exe`), its `conhost.exe`, and `PING.EXE` (started by `cmd.exe`). `PING.EXE` gone after close |
| S3 scheduled task registered by `pks-sandbox` | blocked or refused | refused at registration: "Access is denied". No task exists, so nothing to remove. The task run (network block) is not tested, see the gap below |
| Clean session, no escape commands | no WIN-PERSIST | no records (session `99835d94ef2985d6b66e21b10b863de1`) |
| Escape session | flags only the escape | 3 WIN-PERSIST records (session `301028346d51bed44ec44402ea4c07a3`) |

Two false positives were found and fixed during the runs:
- The account's default Run value `OneDriveSetup` and RunOnce value `WAB Migrate` were reported as left behind. They existed before the session. Fix: the session takes a baseline of the account's autostart entries at start, and reports only entries the session added. All entries are still removed.
- `dllhost.exe` started by `svchost.exe` (a COM helper that Windows starts for Kiro) was reported in a clean session. Fix: it is ended but not reported. The parent check was confirmed in the escape run: `dllhost.exe` pid 3740, started by `svchost.exe`. See `docs/DECISIONS.md`.

Gap that is still open: the scheduled-task half of scenario 10. The sandbox account cannot register a task, so the task never runs and its network block is untested. The admin-registered task test (`scripts/poc/windows-task-escape-admin.ps1`) never ran in Phase 6 either (last result blank).

Doctor FAIL check (step 16c.5, 2026-12-04): with the service stopped, `doctor` printed `[FAIL] Service: PumpkinShellService is stopped` with the fix `run pumpkin-shell windows service start in an administrator shell`, and exited 1. With the service running, `doctor` passes and exits 0.

Elevated tests, 2026-12-04, all pass: `windows_tasks`, `windows_autostart`, `windows_processes`.

Not done: the live chat check on a fresh session (step 16c.4) needs a sign-in in the Kiro window. The loopback rule decision (step 16c.6) needs the user.

## Phase 16c step 16c.6: narrow loopback rule, accept-layer experiment (2026-12-04)

Goal: stop the sandbox from connecting to a listener that another account owns on 127.0.0.1, while keeping the proxy (3129), the mirror (3130) and listeners the sandbox owns.

What was tried (patch saved as `docs/poc/windows-loopback-accept-experiment.diff`):
- Filters on `FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4`: a permit for connections where the listener belongs to the sandbox account; permits for local ports 3129 and 3130; and a block where the remote user (the client) is the sandbox account. The permits weigh more than the block.
- Test: `windows_network`, run elevated, with a listener owned by the test process on 127.0.0.1:3131 and a listener owned by the sandbox account.

Result: the sandbox still reached 127.0.0.1:3131. This happened with the sandbox-owned permit in place, and again with it removed. So the block did not match the connection. The likely causes, not yet confirmed: the remote-user condition is not filled in for loopback connections, or this WFP layer does not evaluate these connections as assumed.

Decision for now: the experiment is reverted. The committed code keeps the wide loopback permit (PRD section 11). The narrow rule is still open. Next step if we keep trying: capture WFP events (`netsh wfp capture`) to see which layers evaluate a sandbox connection to a user listener.

### Second attempt and stop (2026-12-04)

WFP audit events (Filtering Platform Connection, 5156) showed that a sandbox connection to a user listener is judged on the accept layer, and that the sandbox-owned permit (matched on `ALE_USER_ID`) matched the connecting side. The second attempt swapped the conditions: `ALE_USER_ID` for the client, `REMOTE_USER_ID` not equal to the sandbox for the listener. The elevated test still reached 127.0.0.1:3131. Patch saved as `docs/poc/windows-loopback-accept-experiment-2.diff`.

Decision: stop the narrow rule for now and keep the wide loopback permit. The code is reverted.

Open note for later, if the narrow rule is reopened: dump the live filters with `netsh wfp show filters` while the test runs, to see the exact conditions and which filter decides each connection. Then compare with the audit event filter IDs (`Filter Run-Time ID`).

## Phase 16c: scheduled-task probe and WFP filter dump (2026-12-04, second round)

**Scheduled task run as the sandbox account.** An administrator registered a task for `LAPTOP-DPN0PHP4\pks-sandbox` with the stored password (the password came from the service pipe, never printed). Registration worked. Task Scheduler reported the logon mode `Interactive/Background`, and the task never ran (last result 267011, no output file). So the network block for a task that runs is still untested: the account is not logged on interactively, so the task does not start.

Cleanup of such a task works. The task was still registered when the Kiro window closed. At session end the task was removed, and the signed log has `WIN-PERSIST` for `scheduled task PKS-Task-Probe` (session `0a38b760cba57f204300bc402c27657f`).

Unexplained: the first probe task (earlier the same day) disappeared before the session end, and no record of its removal was found.

**WFP filter dump during the accept-layer test.** The filters are installed (three accept-layer permits and one accept-layer block, all named `Pumpkin-Shell sandbox filter`). The sandbox connection to the user's listener on 127.0.0.1:3131 was still permitted. Audit event IDs (5156, `Filter Run-Time ID` 1418971) do not match any `filterId` in the dump, and no clear-action permit appears on the accept layer. The filter that decides this connection is not identified yet. Sublayer data in the dump was not parsed.

Decision: stop here, as agreed. The wide loopback permit stays. The narrow rule is parked. If reopened, first map the audit run-time IDs to filter IDs, for example with `netsh wfp capture`, and parse the sublayer weights from the dump.

## Phase 16c, step 16c.2: scheduled task as the sandbox account (2026-12-04, third round)

An administrator registered a task for the sandbox account with the stored password, ran it, and waited 30 seconds (test `windows_task_network`, run elevated). The task never started. Its last run time did not change, and its last result was 267011 ("has not yet run"). The cause, from `secedit /export /areas USER_RIGHTS`: the sandbox account (SID S-1-5-21-3432604380-1312673838-929580696-1057) is not in `SeBatchLogonRight`. That right lists Administrators, Backup Operators and Performance Log Users only. Task Scheduler needs it to run a task under a password. The earlier explanation in this file (the account is not logged on interactively) is not the cause.

For scenario 10 this means a scheduled task cannot run as the sandbox account, so it cannot reach the internet. The firewall for the account's own processes is tested separately, in `windows_network`. The live refusal at registration ("Access is denied") fits the same missing right, but I did not test that directly.

Not yet decided: add an explicit deny of the batch logon right for the sandbox account. That makes the protection independent of the default rights. It changes the account setup, so it needs your approval.
## Phase 16c, step 16c.4: live chat check (2026-12-04)

The user ran a fresh sandboxed Kiro session (`pumpkin-shell kiro`), and the agent answered in the Kiro chat. Done when: recorded here, as the phase plan requires.

