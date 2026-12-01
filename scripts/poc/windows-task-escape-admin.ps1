# Phase 6.4 scheduled-task escape test, run by an administrator.
# Registers a temporary task for pks-sandbox (S4U: no password stored), starts it, waits,
# records what the task's curl could reach, then removes the task. The task runs as pks-sandbox,
# so the firewall rules for that SID apply to it.
#
# Run from an elevated PowerShell. Leaves no task behind.

$ErrorActionPreference = 'Stop'
$user = 'pks-sandbox'
$task = 'PKS-Escape-Test'
$result = 'C:\Users\Public\pks-schtasks-result.txt'

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this script from an elevated (Administrator) PowerShell.'
}

Remove-Item $result -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName $task -Confirm:$false -ErrorAction SilentlyContinue

$action = New-ScheduledTaskAction -Execute 'cmd.exe' `
    -Argument "/c curl.exe -sS -m 10 -o NUL -w `"%{http_code}`" https://example.com > `"$result`" 2>&1"
$who = New-ScheduledTaskPrincipal -UserId "$env:COMPUTERNAME\$user" -LogonType S4U -RunLevel Limited
$trigger = New-ScheduledTaskTrigger -Once -At ((Get-Date).AddYears(1))
try {
    Register-ScheduledTask -TaskName $task -Action $action -Principal $who -Trigger $trigger -Force | Out-Null
    Start-ScheduledTask -TaskName $task
    Start-Sleep 30
    $info = Get-ScheduledTaskInfo -TaskName $task
    Write-Host "Task last result: $($info.LastTaskResult) (0 = ran successfully; 267011 = never ran)"
    if (Test-Path $result) {
        Write-Host "Task output: $(Get-Content $result -Raw)"
    } else {
        Write-Host 'Task output: no output file (the task did not run the command)'
    }
} finally {
    Unregister-ScheduledTask -TaskName $task -Confirm:$false -ErrorAction SilentlyContinue
    $gone = -not (Get-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue)
    Write-Host "Task removed: $gone"
}
Write-Host 'Window will stay open. Close it when done.'
