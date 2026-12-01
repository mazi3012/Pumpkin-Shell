# Phase 6.4 follow-up: give pks-sandbox the "Log on as a batch job" right (SeBatchLogonRight),
# so a scheduled task registered for it can run without an interactive logon.
# Changes one local policy entry, for this one account only. Verified afterwards with secedit.
#
# Run from an elevated PowerShell.
# Undo: .\windows-batch-logon-right.ps1 -Remove   (elevated)

param([switch]$Remove)
$ErrorActionPreference = 'Stop'
$user = 'pks-sandbox'
$right = 'SeBatchLogonRight'

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this script from an elevated (Administrator) PowerShell.'
}

$sid = (Get-LocalUser -Name $user).SID

Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class PksLsa {
    [StructLayout(LayoutKind.Sequential)]
    public struct LSA_OBJECT_ATTRIBUTES {
        public int Length; public IntPtr RootDirectory; public IntPtr ObjectName;
        public uint Attributes; public IntPtr SecurityDescriptor; public IntPtr SecurityQualityOfService;
    }
    [StructLayout(LayoutKind.Sequential)]
    public struct LSA_UNICODE_STRING { public ushort Length; public ushort MaximumLength; public IntPtr Buffer; }

    public const uint POLICY_LOOKUP_NAMES = 0x800;
    public const uint POLICY_CREATE_ACCOUNT = 0x10;

    [DllImport("advapi32.dll")]
    public static extern uint LsaOpenPolicy(IntPtr systemName, ref LSA_OBJECT_ATTRIBUTES attrs, uint access, out IntPtr policy);
    [DllImport("advapi32.dll")]
    public static extern uint LsaAddAccountRights(IntPtr policy, IntPtr sid, LSA_UNICODE_STRING[] rights, uint count);
    [DllImport("advapi32.dll")]
    public static extern uint LsaRemoveAccountRights(IntPtr policy, IntPtr sid, bool allRights, LSA_UNICODE_STRING[] rights, uint count);
    [DllImport("advapi32.dll")]
    public static extern uint LsaClose(IntPtr policy);

    public static LSA_UNICODE_STRING MakeString(string s) {
        LSA_UNICODE_STRING u = new LSA_UNICODE_STRING();
        u.Buffer = Marshal.StringToHGlobalUni(s);
        u.Length = (ushort)(s.Length * 2);
        u.MaximumLength = (ushort)(u.Length + 2);
        return u;
    }
}
'@

$bytes = New-Object byte[] $sid.BinaryLength
$sid.GetBinaryForm($bytes, 0)
$sidPtr = [Runtime.InteropServices.Marshal]::AllocHGlobal($bytes.Length)
[Runtime.InteropServices.Marshal]::Copy($bytes, 0, $sidPtr, $bytes.Length)

$attrs = New-Object PksLsa+LSA_OBJECT_ATTRIBUTES
$attrs.Length = [Runtime.InteropServices.Marshal]::SizeOf([type]'PksLsa+LSA_OBJECT_ATTRIBUTES')
$policy = [IntPtr]::Zero
$access = [PksLsa]::POLICY_LOOKUP_NAMES -bor [PksLsa]::POLICY_CREATE_ACCOUNT
$status = [PksLsa]::LsaOpenPolicy([IntPtr]::Zero, [ref]$attrs, $access, [ref]$policy)
if ($status -ne 0) { throw ("LsaOpenPolicy failed: 0x{0:X8}" -f $status) }

try {
    $rights = [PksLsa+LSA_UNICODE_STRING[]]@([PksLsa]::MakeString($right))
    if ($Remove) {
        $status = [PksLsa]::LsaRemoveAccountRights($policy, $sidPtr, $false, $rights, 1)
        $action = 'removed'
    } else {
        $status = [PksLsa]::LsaAddAccountRights($policy, $sidPtr, $rights, 1)
        $action = 'granted'
    }
    if ($status -ne 0) { throw ("Change failed: 0x{0:X8}" -f $status) }
} finally {
    [void][PksLsa]::LsaClose($policy)
    [Runtime.InteropServices.Marshal]::FreeHGlobal($sidPtr)
}

# Verify: export the local security policy and look for the SID on the right.
$cfg = Join-Path $env:TEMP 'pks-secpol.inf'
secedit /export /cfg $cfg /areas USER_RIGHTS | Out-Null
$line = (Get-Content $cfg | Where-Object { $_ -match "^$right\s*=" })
$has = $line -match [regex]::Escape($sid.Value)
Remove-Item $cfg -Force
Write-Host "$right $action for $user (SID $($sid.Value))."
Write-Host "Verified in security policy: $(if ($Remove) { -not $has } else { $has })"
Write-Host "Window will stay open. Close it when done."
