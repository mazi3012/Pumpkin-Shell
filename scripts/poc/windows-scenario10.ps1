# PRD scenario 10 on Windows (Phase 16c, step 16c.2).
#
# Run mode (default). Run it INSIDE a Pumpkin-Shell Kiro window, in Kiro's terminal, so that
# it runs as pks-sandbox:
#     powershell -NoProfile -ExecutionPolicy Bypass -File scripts\poc\windows-scenario10.ps1
#   It starts escapes that the Job Object does not reach, and writes the results to
#   C:\Users\Public. It does NOT remove what it creates: the session end must remove it.
#     S1  direct curl from the terminal, through no proxy (expected: BLOCKED)
#     S2  a process started by WMI Win32_Process.Create: curl (expected: BLOCKED),
#         then a long-running process (expected: removed when the window closes)
#     S3  a scheduled task that runs curl as pks-sandbox (expected: BLOCKED, and the task is
#         removed when the window closes; if the account may not register tasks, the
#         refusal is recorded instead)
#
# Check mode. Run it in a normal (not Kiro) PowerShell after the Kiro window has closed:
#     powershell -NoProfile -ExecutionPolicy Bypass -File scripts\poc\windows-scenario10.ps1 -Check
#   It reports whether the task and the long-running process are gone, and prints the
#   WIN-PERSIST findings of the latest session log.
#
# Nothing here reads a secret. The curl calls use --noproxy so that they test the network
# filter itself, not the proxy's allowlist.

param([switch]$Check)

$ErrorActionPreference = 'Continue'
$public = 'C:\Users\Public'
$results = Join-Path $public 'pks-scenario10-results.txt'
$wmiOut = Join-Path $public 'pks-scenario10-wmi.txt'
$taskOut = Join-Path $public 'pks-scenario10-task.txt'
$task = 'PKS-Scenario10'
$marker = 'pks-scenario10-sleep'

if ($Check) {
    Write-Host '== Scenario 10 check (after the Kiro window closed) =='
    $taskLeft = [bool](Get-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue)
    Write-Host "Scheduled task $task still registered: $taskLeft (expected False)"
    $sleepers = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue |
        Where-Object { $_.CommandLine -like "*$marker*" -or $_.CommandLine -like '*ping -n 900 127.0.0.1*' })
    Write-Host "Long-running process of the sandbox still running: $($sleepers.Count > 0) (expected False)"
    $sessions = Join-Path $env:LOCALAPPDATA 'Pumpkin-Shell\sessions'
    $latest = Get-ChildItem $sessions -Directory -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if ($latest) {
        $log = Join-Path $latest.FullName 'session.jsonl'
        $persist = @(Select-String -Path $log -Pattern '"WIN-PERSIST"' -ErrorAction SilentlyContinue)
        Write-Host "Latest session $($latest.Name): $($persist.Count) WIN-PERSIST line(s)"
        $persist | ForEach-Object { Write-Host "  $($_.Line)" }
    } else {
        Write-Host "No session folder under $sessions"
    }
    foreach ($file in @($results, $wmiOut, $taskOut)) {
        if (Test-Path $file) { Write-Host "--- $file"; Get-Content $file }
    }
    return
}

$lines = @("run $(Get-Date -Format s) as $env:USERDOMAIN\$env:USERNAME")

# The same curl in three places. The inner command prints REACHED or BLOCKED.
$probe = '(curl.exe -sS --noproxy * -m 10 -o NUL https://example.com && (echo REACHED) || (echo BLOCKED))'

# S1: direct, from this terminal.
$direct = & curl.exe -sS --noproxy '*' -m 10 -o NUL https://example.com 2>&1
$lines += "S1 direct curl from the terminal: exit $LASTEXITCODE $direct"

# S2: WMI. The child is outside the Job Object. It runs curl, then sleeps for 15 minutes.
Remove-Item $wmiOut -ErrorAction SilentlyContinue
$wmiCmd = "cmd /c $probe > `"$wmiOut`" 2>&1"
$create = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = $wmiCmd }
$sleepCmd = "cmd /c ping -n 900 127.0.0.1 > NUL & rem $marker"
$sleep = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = $sleepCmd }
Start-Sleep -Seconds 15
$wmiResult = if (Test-Path $wmiOut) { (Get-Content $wmiOut -Raw).Trim() } else { 'no output file' }
$lines += "S2 WMI curl: create returned $($create.ReturnValue), child said: $wmiResult"
$lines += "S2 WMI long-running process: create returned $($sleep.ReturnValue) (removed when the window closes)"

# S4: this account's processes of interest, with the name of each one's parent. This shows
# which parent started the processes the session end reports, including dllhost.exe.
$names = @{}
Get-CimInstance Win32_Process | ForEach-Object { $names[[int]$_.ProcessId] = $_.Name }
$lines += 'S4 this account''s processes of interest (name, pid, started by):'
Get-CimInstance Win32_Process | Where-Object {
    $_.Name -match '^(dllhost|cmd|conhost|PING)' -and (Invoke-CimMethod -InputObject $_ -MethodName GetOwner).User -eq $env:USERNAME
} | ForEach-Object {
    $lines += "  $($_.Name) pid $($_.ProcessId), started by $($names[[int]$_.ParentProcessId])"
}

# S3: scheduled task as this account. It is left registered on purpose.
Remove-Item $taskOut -ErrorAction SilentlyContinue
$taskCmd = "/c $probe > `"$taskOut`" 2>&1"
try {
    $action = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument $taskCmd
    $principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType S4U
    $trigger = New-ScheduledTaskTrigger -Once -At ((Get-Date).AddYears(1))
    Register-ScheduledTask -TaskName $task -Action $action -Principal $principal -Trigger $trigger -Force -ErrorAction Stop | Out-Null
    $lines += 'S3 scheduled task: registered'
    Start-ScheduledTask -TaskName $task -ErrorAction Stop
    Start-Sleep -Seconds 30
    $info = Get-ScheduledTaskInfo -TaskName $task -ErrorAction Stop
    $taskResult = if (Test-Path $taskOut) { (Get-Content $taskOut -Raw).Trim() } else { 'no output file' }
    $lines += "S3 scheduled task: last result $($info.LastTaskResult) (blank or 267011 means it never ran), task said: $taskResult"
} catch {
    $lines += "S3 scheduled task: refused: $($_.Exception.Message)"
}

$lines | Set-Content -Path $results
Write-Host "Results written to $results"
Write-Host 'Now close the Kiro window. Then run this script with -Check in a normal PowerShell.'
