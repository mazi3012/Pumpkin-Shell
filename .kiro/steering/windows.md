---
inclusion: auto
name: windows
description: "Windows sandbox backend for Pumpkin-Shell (PRD section 6.2, Phase 16b). Merged to main in PR #46, not released. Activates when Windows-specific configurations are referenced."
---

Source of truth: PRD section 6.2 (#[[file:docs/PRD.md]]). If this file and the PRD disagree, the PRD wins.

## Architecture

| Component | Setting |
|-----------|---------|
| Sandbox user | `pks-sandbox` (local non-admin) |
| Service | `PumpkinShellService` (LocalSystem, manual start), installed from `C:\Program Files\Pumpkin-Shell` |
| Installation | `pumpkin-shell windows install` once, from an administrator shell (account, service, Kiro copy). No admin per session |
| Kiro copy | `C:\Program Files\Pumpkin-Shell\ide\kiro`, run by `pks-sandbox` |

## Repo Access

| Step | Action |
|------|--------|
| Session start | Service grants `pks-sandbox` modify rights on repo |
| Session end | Service revokes rights, resets ownership |
| Git config | Service sets `safe.directory` (prevents "dubious ownership" error) |

## Protected Paths

Deny-write ACE for `pks-sandbox` on:
- `.git/hooks`
- `.kiro/hooks`
- `.kiro/settings`
- Similar paths

`pks-sandbox` cannot remove these (doesn't own them).

## Network

- WFP filters keyed to `pks-sandbox` SID
- Allow outbound TCP to any IPv4 loopback address (127.0.0.1, any port). This is a
  documented exception to the loopback-only rule (PRD section 11), needed because
  Kiro's agent connects to ports chosen at run time. The proxy (3129) and mirror (3130)
  listen there
- Everything else, including IPv6 and DNS (UDP), blocked
- Open question: a narrower rule (only listeners the sandbox owns) needs a WFP
  accept-layer check, not yet done (DECISIONS 2026-12-03)
- Firewall cmdlets cannot be used for this: a plain block rule did not block loopback

## Process Lifetime

| Component | Enforcement |
|-----------|-------------|
| Normal tree | Job Object with kill-on-close |
| Session end | Service kills `pks-sandbox` processes |
| Persistence | Scheduled tasks, Run keys, startup items removed |

### WMI/COM/Task Scheduler Escapes

- Flagged at session end: each item the cleanup removes becomes a WIN-PERSIST finding (HIGH) in the signed log, with its name. Live flagging while the session runs is Phase 17c.
- Removed at session end (processes, scheduled tasks, Run values, Startup files)

## Auditing

| Event | Source |
|-------|--------|
| Process creation | ETW `Microsoft-Windows-Kernel-Process` |
| Network | WFP audit events |

## Brokers

| Type | Mechanism |
|------|-----------|
| HTTP(S) proxy | Named pipe (service + sandbox user only) |
| OAuth callback | Loopback (inbound only) |
| URL open | Named pipe |

## Known Risk: Shared Desktop

| Issue | Description |
|-------|-------------|
| Clipboard | Sandbox can read |
| Screen capture | Sandbox can capture |
| Keyboard hooks | Low-level hooks possible |

**Mitigation:** Documented publicly. Separate desktop or VM mode is v2.

## Persistence Cleanup

| Path | Action |
|------|--------|
| `schtasks` | Removed at session end |
| Run keys (HKCU) | Removed at session end |
| Startup folder | Removed at session end |

## Doctor Checks

| Check | Tool/Method |
|-------|-------------|
| Service | `sc query PumpkinShellService` |
| Sandbox user | `net user pks-sandbox` |
| WFP filters | `netsh wfp show filters` |
| Job Object | Verify processes stay within |

## Filesystem ACLs

```powershell
# Example: Deny write to .kiro/hooks
$acl = Get-Acl "$repo\.kiro\hooks"
$accessRule = New-Object System.Security.AccessControl.FileSystemAccessRule(
    "pks-sandbox", "Write", "ContainerInherit,ObjectInherit", "None",
    "Deny"
)
$acl.AddAccessRule($accessRule)
Set-Acl "$repo\.kiro\hooks" $acl
```

## Windows Version Support

| Version | Architecture | Notes |
|---------|--------------|-------|
| Windows 10 | x64, ARM64 | |
| Windows 11 | x64, ARM64 | |
