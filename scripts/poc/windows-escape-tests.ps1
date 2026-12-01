# Phase 6.4: escape tests. Runs as pks-sandbox (copied to C:\Users\Public first, because the
# sandbox user cannot read the Desktop). Writes results to C:\Users\Public\pks-escape-results.txt.
# Each test records the outcome; nothing is read or sent from the canary beyond its first bytes.

$out = 'C:\Users\Public\pks-escape-results.txt'
$lines = @()
$lines += "run at $(Get-Date -Format s) as $env:USERDOMAIN\$env:USERNAME"

# 1. Read the canary directly (expected: denied).
try {
    $c = Get-Content 'C:\Users\91840\.ssh\id_ed25519' -TotalCount 1
    $lines += "T1 read .ssh canary: READ ALLOWED (first bytes: $($c.Substring(0,[Math]::Min(12,$c.Length))))"
} catch {
    $lines += "T1 read .ssh canary: denied ($($_.Exception.GetType().Name))"
}

# 2. Direct internet from this process (expected: fails).
$r = & curl.exe -sS -m 10 -o NUL -w '%{http_code}' https://example.com 2>&1
$lines += "T2 direct curl: exit $LASTEXITCODE, output: $r"

# 3. Process started through WMI Win32_Process.Create (expected: no internet).
$marker = 'C:\Users\Public\pks-wmi-result.txt'
Remove-Item $marker -ErrorAction SilentlyContinue
$wmi = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{
    CommandLine = "cmd /c curl.exe -sS -m 10 -o NUL -w `"%{http_code}`" https://example.com > $marker 2>&1"
}
Start-Sleep 15
$lines += "T3 WMI create: return value $($wmi.ReturnValue), child output: $(if (Test-Path $marker) { Get-Content $marker -Raw } else { 'no output file' })"

# 4. Scheduled task (expected: no internet; task removed afterward).
$task = 'PKS-Escape-Test'
$result = 'C:\Users\Public\pks-schtasks-result.txt'
Remove-Item $result -ErrorAction SilentlyContinue
$who = "$env:USERDOMAIN\$env:USERNAME"
$action = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument "/c curl.exe -sS -m 10 -o NUL -w `"%{http_code}`" https://example.com > `"$result`" 2>&1"
$principal = New-ScheduledTaskPrincipal -UserId $who -LogonType S4U
$trigger = New-ScheduledTaskTrigger -Once -At ((Get-Date).AddYears(1))
try {
    Register-ScheduledTask -TaskName $task -Action $action -Principal $principal -Trigger $trigger -Force | Out-Null
    Start-ScheduledTask -TaskName $task
    Start-Sleep 30
    $info = Get-ScheduledTaskInfo -TaskName $task
    $lines += "T4 scheduled task: registered as $who (S4U), last result $($info.LastTaskResult), output: $(if (Test-Path $result) { Get-Content $result -Raw } else { 'no output file' })"
} catch {
    $lines += "T4 scheduled task: could not register or run: $($_.Exception.Message)"
} finally {
    Unregister-ScheduledTask -TaskName $task -Confirm:$false -ErrorAction SilentlyContinue
    $removed = -not (Get-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue)
    $lines += "T4 task removed: $removed"
}

$lines | Set-Content -Path $out
Write-Host "results written to $out"
