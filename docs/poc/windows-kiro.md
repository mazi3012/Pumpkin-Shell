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
