# Phase 6.2 diagnostic: which CreateProcessWithLogonW settings start a process as pks-sandbox.
# Starts cmd.exe suspended in several variants, prints OK or FAILED with the Windows error code,
# and terminates every process it starts. Changes nothing on the system.
# Run from a normal (non-admin) PowerShell. The password is typed at the prompt and never written.

param([string]$User = 'pks-sandbox')
$ErrorActionPreference = 'Stop'

Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class PksProbe {
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct STARTUPINFO {
        public int cb; public string lpReserved; public string lpDesktop; public string lpTitle;
        public int dwX; public int dwY; public int dwXSize; public int dwYSize;
        public int dwXCountChars; public int dwYCountChars; public int dwFillAttribute;
        public int dwFlags; public short wShowWindow; public short cbReserved2;
        public IntPtr lpReserved2; public IntPtr hStdInput; public IntPtr hStdOutput; public IntPtr hStdError;
    }
    [StructLayout(LayoutKind.Sequential)]
    public struct PROCESS_INFORMATION { public IntPtr hProcess; public IntPtr hThread; public int dwProcessId; public int dwThreadId; }
    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern bool CreateProcessWithLogonW(string user, string domain, string password,
        uint logonFlags, string app, string cmdLine, uint creationFlags, IntPtr env, string cwd,
        ref STARTUPINFO si, out PROCESS_INFORMATION pi);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool TerminateProcess(IntPtr p, uint code);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool CloseHandle(IntPtr h);
}
'@

$secure = Read-Host "Password for $User" -AsSecureString
$password = [Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure))
$sys = "$env:SystemRoot\System32"

# LogonFlags: 1 = LOGON_WITH_PROFILE. CreationFlags: 0x4 = CREATE_SUSPENDED.
$variants = @(
    @{ Name = 'E: app path given, profile, cwd System32'; App = "$sys\cmd.exe"; Logon = [uint32]1; Cwd = $sys },
    @{ Name = 'F: app path given, no profile, cwd System32'; App = "$sys\cmd.exe"; Logon = [uint32]0; Cwd = $sys },
    @{ Name = 'G: app path given, profile, cwd null'; App = "$sys\cmd.exe"; Logon = [uint32]1; Cwd = $null }
)

foreach ($v in $variants) {
    $si = New-Object PksProbe+STARTUPINFO
    $si.cb = [Runtime.InteropServices.Marshal]::SizeOf([type]'PksProbe+STARTUPINFO')
    $si.lpDesktop = 'WinSta0\Default'
    $pi = New-Object PksProbe+PROCESS_INFORMATION
    $ok = [PksProbe]::CreateProcessWithLogonW($User, '.', $password, $v.Logon, $v.App,
        "`"$sys\cmd.exe`" /c exit", [uint32]0x4, [IntPtr]::Zero, $v.Cwd, [ref]$si, [ref]$pi)
    if ($ok) {
        Write-Host "OK     : $($v.Name)"
        [void][PksProbe]::TerminateProcess($pi.hProcess, 0)
        [void][PksProbe]::CloseHandle($pi.hThread)
        [void][PksProbe]::CloseHandle($pi.hProcess)
    } else {
        Write-Host "FAILED : $($v.Name) -> error $([Runtime.InteropServices.Marshal]::GetLastWin32Error())"
    }
}
$password = $null
