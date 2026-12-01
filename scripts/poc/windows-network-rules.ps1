# Phase 6.3: outbound firewall rules for the pks-sandbox user.
# Blocks every outbound connection from pks-sandbox except IPv4 loopback (127.0.0.0/8),
# so the stub proxy on 127.0.0.1 stays reachable. Blocks all IPv6, which the proxy does not use.
# DNS is blocked too: DNS servers are remote addresses.
#
# Run from an elevated PowerShell. Changes only two firewall rules.
# Undo: .\windows-network-rules.ps1 -Remove   (elevated)

param([switch]$Remove)
$ErrorActionPreference = 'Stop'
$user = 'pks-sandbox'
$names = @('PKS sandbox block outbound IPv4', 'PKS sandbox block outbound IPv6')

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this script from an elevated (Administrator) PowerShell.'
}

if ($Remove) {
    foreach ($n in $names) { Remove-NetFirewallRule -DisplayName $n -ErrorAction SilentlyContinue }
    Write-Host 'Removed the two PKS sandbox firewall rules (if they existed).'
    return
}

$sid = (Get-LocalUser -Name $user).SID.Value
$localUser = "O:LSD:(A;;CC;;;$sid)"

foreach ($n in $names) { Remove-NetFirewallRule -DisplayName $n -ErrorAction SilentlyContinue }

New-NetFirewallRule -DisplayName $names[0] -Direction Outbound -Action Block -Enabled True `
    -Profile Any -LocalUser $localUser `
    -RemoteAddress '0.0.0.0-126.255.255.255','128.0.0.0-255.255.255.255' | Out-Null

New-NetFirewallRule -DisplayName $names[1] -Direction Outbound -Action Block -Enabled True `
    -Profile Any -LocalUser $localUser `
    -RemoteAddress '::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff' | Out-Null

Get-NetFirewallRule -DisplayName 'PKS sandbox*' | Select-Object DisplayName,Direction,Action,Enabled | Format-Table -AutoSize
Write-Host "Rules set for $user (SID $sid). Window will stay open. Close it when done."
