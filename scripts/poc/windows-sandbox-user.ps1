# Phase 6.1: create the non-admin sandbox user `pks-sandbox`.
# Run from an elevated PowerShell. Nothing here is secret: the password is typed
# at the prompt, kept as a SecureString, and never written to disk or printed.
# Undo: Remove-LocalUser -Name pks-sandbox   (elevated)

$ErrorActionPreference = 'Stop'
$name = 'pks-sandbox'

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this script from an elevated (Administrator) PowerShell.'
}

if (Get-LocalUser -Name $name -ErrorAction SilentlyContinue) {
    throw "User '$name' already exists. Nothing changed."
}

$pw1 = Read-Host "Choose a password for $name (16+ characters)" -AsSecureString
$pw2 = Read-Host 'Type it again' -AsSecureString
$plain1 = [Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($pw1))
$plain2 = [Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($pw2))
if ($plain1 -ne $plain2 -or $plain1.Length -lt 16) {
    throw 'Passwords do not match or are shorter than 16 characters. Nothing changed.'
}
$plain1 = $null; $plain2 = $null

New-LocalUser -Name $name -Password $pw1 -PasswordNeverExpires -UserMayNotChangePassword `
    -Description 'Pumpkin-Shell sandbox user (Phase 6 PoC)' | Out-Null

# Must not be an administrator.
if (Get-LocalGroupMember -Group 'Administrators' | Where-Object { $_.Name -like "*\$name" }) {
    Remove-LocalUser -Name $name
    throw "$name was added to Administrators. It has been removed again."
}

$sid = (Get-LocalUser -Name $name).SID.Value
Write-Host ''
Write-Host "Created $name. SID: $sid"
Write-Host 'Administrators membership: none (checked)'
Write-Host 'Window will stay open. Close it when done.'
