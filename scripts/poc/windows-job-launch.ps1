# Phase 6.2: start a program as pks-sandbox inside a Job Object with kill-on-close.
# Run from a normal (non-admin) PowerShell. The password is typed at the terminal prompt
# and is never written to disk or printed.
#
# How it works: the program starts suspended as pks-sandbox, is put in a Job Object,
# then resumes. The launcher keeps the job handle open. When the launcher exits
# (window closed, Ctrl+C, crash), Windows closes the handle and kills every process in the job.
#
# The program is created suspended, put in the job, then resumed, so it never runs outside the job.
# Not covered here: processes started outside the job (WMI, scheduled tasks). That is step 6.4.

param(
    [string]$Exe = 'C:\Windows\System32\cmd.exe',
    [string]$Arguments = '',
    [string]$User = 'pks-sandbox',
    [switch]$NoJob
)
$ErrorActionPreference = 'Stop'

Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class PksJob {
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
    [StructLayout(LayoutKind.Sequential)]
    public struct JOBOBJECT_BASIC_LIMIT_INFORMATION {
        public long PerProcessUserTimeLimit; public long PerJobUserTimeLimit; public uint LimitFlags;
        public UIntPtr MinimumWorkingSetSize; public UIntPtr MaximumWorkingSetSize;
        public uint ActiveProcessLimit; public UIntPtr Affinity; public uint PriorityClass; public uint SchedulingClass;
    }
    [StructLayout(LayoutKind.Sequential)]
    public struct IO_COUNTERS { public ulong a, b, c, d, e, f; }
    [StructLayout(LayoutKind.Sequential)]
    public struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION {
        public JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation; public IO_COUNTERS IoInfo;
        public UIntPtr ProcessMemoryLimit; public UIntPtr JobMemoryLimit;
        public UIntPtr PeakProcessMemoryUsed; public UIntPtr PeakJobMemoryUsed;
    }

    public const uint LOGON_WITH_PROFILE = 0x1;
    public const uint CREATE_SUSPENDED = 0x4;
    public const int JobObjectExtendedLimitInformation = 9;
    public const uint JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000;

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern IntPtr CreateJobObject(IntPtr attrs, string name);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool SetInformationJobObject(IntPtr job, int infoClass, IntPtr info, uint len);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);
    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern bool CreateProcessWithLogonW(string user, string domain, string password,
        uint logonFlags, string app, string cmdLine, uint creationFlags, IntPtr env, string cwd,
        ref STARTUPINFO si, out PROCESS_INFORMATION pi);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern uint ResumeThread(IntPtr thread);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool TerminateProcess(IntPtr p, uint code);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern uint WaitForSingleObject(IntPtr handle, uint ms);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool GetExitCodeProcess(IntPtr p, out uint code);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool CloseHandle(IntPtr h);
}
'@

if (-not (Test-Path -LiteralPath $Exe)) { throw "Program not found: $Exe" }

$secure = Read-Host "Password for $User" -AsSecureString
$password = [Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure))

$job = [PksJob]::CreateJobObject([IntPtr]::Zero, $null)
if ($job -eq [IntPtr]::Zero) { throw "CreateJobObject failed: $([Runtime.InteropServices.Marshal]::GetLastWin32Error())" }

$limits = New-Object PksJob+JOBOBJECT_EXTENDED_LIMIT_INFORMATION
$limits.BasicLimitInformation.LimitFlags = [PksJob]::JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
$size = [Runtime.InteropServices.Marshal]::SizeOf([type]'PksJob+JOBOBJECT_EXTENDED_LIMIT_INFORMATION')
$limPtr = [Runtime.InteropServices.Marshal]::AllocHGlobal($size)
[Runtime.InteropServices.Marshal]::StructureToPtr($limits, $limPtr, $false)
if (-not [PksJob]::SetInformationJobObject($job, [PksJob]::JobObjectExtendedLimitInformation, $limPtr, [uint32]$size)) {
    throw "SetInformationJobObject failed: $([Runtime.InteropServices.Marshal]::GetLastWin32Error())"
}

$si = New-Object PksJob+STARTUPINFO
$si.cb = [Runtime.InteropServices.Marshal]::SizeOf([type]'PksJob+STARTUPINFO')
$pi = New-Object PksJob+PROCESS_INFORMATION
$cmd = "`"$Exe`" $Arguments".Trim()
$cwd = Split-Path -Parent $Exe

$ok = [PksJob]::CreateProcessWithLogonW($User, '.', $password, [PksJob]::LOGON_WITH_PROFILE,
    $Exe, $cmd, [PksJob]::CREATE_SUSPENDED, [IntPtr]::Zero, $cwd, [ref]$si, [ref]$pi)
$password = $null
if (-not $ok) { throw "CreateProcessWithLogonW failed: $([Runtime.InteropServices.Marshal]::GetLastWin32Error())" }

if (-not $NoJob) {
    if (-not [PksJob]::AssignProcessToJobObject($job, $pi.hProcess)) {
        $err = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
        [void][PksJob]::TerminateProcess($pi.hProcess, 1)
        throw "AssignProcessToJobObject failed: $err (process stopped)"
    }
}
[void][PksJob]::ResumeThread($pi.hThread)
if ($NoJob) { Write-Host "Started $User process $($pi.dwProcessId) WITHOUT a job (diagnostic)." }
else { Write-Host "Started $User process $($pi.dwProcessId) inside the job. Closing this window kills it and its children." }

[void][PksJob]::WaitForSingleObject($pi.hProcess, [uint32]::MaxValue)
[uint32]$code = 0
[void][PksJob]::GetExitCodeProcess($pi.hProcess, [ref]$code)
Write-Host "Process exited with code $code."
[void][PksJob]::CloseHandle($pi.hThread)
[void][PksJob]::CloseHandle($pi.hProcess)
[void][PksJob]::CloseHandle($job)
[Runtime.InteropServices.Marshal]::FreeHGlobal($limPtr)
