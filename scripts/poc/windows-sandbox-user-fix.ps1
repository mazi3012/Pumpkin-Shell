# Phase 6.1 follow-up: make pks-sandbox require a password and be a standard user.
# Run from an elevated PowerShell. Changes only this one account. Prints no secrets.

$ErrorActionPreference = 'Stop'
$name = 'pks-sandbox'

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this script from an elevated (Administrator) PowerShell.'
}
if (-not (Get-LocalUser -Name $name -ErrorAction SilentlyContinue)) {
    throw "User '$name' does not exist."
}

# 1. Password must be required (no blank logon).
net user $name /passwordreq:yes | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'net user /passwordreq:yes failed.' }

# 2. Standard user group (Users) so the account can log on locally.
Add-LocalGroupMember -Group 'Users' -Member $name -ErrorAction SilentlyContinue

# 3. Verify: no admin rights, password required, in Users.
$admins = Get-LocalGroupMember -Group 'Administrators' | Where-Object { $_.Name -like "*\$name" }
$req = (net user $name | Select-String 'Password required').ToString()
$users = Get-LocalGroupMember -Group 'Users' | Where-Object { $_.Name -like "*\$name" }
Write-Host ''
Write-Host "Administrators: $(if ($admins) { 'MEMBER (bad)' } else { 'none' })"
Write-Host "Users group:    $(if ($users) { 'yes' } else { 'NO' })"
Write-Host "$($req.Trim())"
Write-Host 'Window will stay open. Close it when done.'
