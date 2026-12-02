# Pumpkin-Shell installer for Windows (Phase 21). Works in Windows PowerShell 5.1 and PowerShell 7.
#
# Download this file, read it, then run it. Do not pipe it into iex.
#
# What it changes (it asks first):
#   - copies pumpkin-shell.exe, LICENSE and README.md to
#     %LOCALAPPDATA%\Programs\Pumpkin-Shell
#   - adds that folder to your user PATH
# It needs no administrator rights, installs no service, and creates no firewall rules.
# Undo: .\install.ps1 -Uninstall
#
# Checks before anything is installed (all fail closed):
#   1. The zip's SHA-256 matches the .sha256 file. This catches a corrupted download.
#      The hash comes from the same release, so it does not prove who built the file.
#   2. The Sigstore bundle proves the zip was built by this project's release workflow.
#      It needs the cosign program. Without cosign, installing needs -AllowHashOnly
#      (or a typed "y"), and the script says that origin was not proven.
#   3. The zip holds only the three expected files, with no folders.
#
# Windows will show a SmartScreen warning for an unsigned download (see the README).

param(
    # 'latest', or a version such as 1.0.5.
    [string]$Version = 'latest',
    # A folder that already holds the three downloaded files. Skips the download.
    [string]$Source = '',
    [string]$InstallDir = (Join-Path $env:LOCALAPPDATA 'Programs\Pumpkin-Shell'),
    # Answer yes to the "change my PATH" question.
    [switch]$Yes,
    # Allow installing without the Sigstore check, when cosign is not installed.
    [switch]$AllowHashOnly,
    [switch]$Uninstall
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
# Windows PowerShell 5.1 may default to old TLS versions.
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$repo = 'mazi3012/Pumpkin-Shell'
$zipName = 'pumpkin-shell_windows_x86_64.zip'
$allowedEntries = @('pumpkin-shell.exe', 'LICENSE', 'README.md')
$marker = Join-Path $InstallDir '.pumpkin-shell-install'
$identity = 'https://github.com/mazi3012/[Pp]umpkin-[Ss]hell/.github/workflows/release.yml@refs/tags/v.*'
$issuer = 'https://token.actions.githubusercontent.com'

function Confirm-Step([string]$Question) {
    if ($Yes) { return $true }
    $answer = Read-Host "$Question (y/N)"
    return ($answer -eq 'y' -or $answer -eq 'Y')
}

function Get-UserPathEntries {
    $raw = [Environment]::GetEnvironmentVariable('Path', 'User')
    if ([string]::IsNullOrEmpty($raw)) { return @() }
    return @($raw.Split(';') | Where-Object { $_ -ne '' })
}

function Set-UserPathEntries([string[]]$Entries) {
    [Environment]::SetEnvironmentVariable('Path', ($Entries -join ';'), 'User')
}

function Test-SameDir([string]$A, [string]$B) {
    return ($A.TrimEnd('\') -ieq $B.TrimEnd('\'))
}

if ($Version -ne 'latest' -and $Version -notmatch '^\d+\.\d+\.\d+$') {
    throw "Version must be 'latest' or look like 1.0.5."
}

if ($Uninstall) {
    if (-not (Test-Path -LiteralPath $marker)) {
        throw "$InstallDir was not installed by this script (no marker file). Nothing was removed."
    }
    Write-Host "This removes $InstallDir and its entry in your user PATH."
    if (-not (Confirm-Step 'Continue?')) { Write-Host 'Nothing changed.'; return }
    Remove-Item -LiteralPath $InstallDir -Recurse -Force
    $kept = @(Get-UserPathEntries | Where-Object { -not (Test-SameDir $_ $InstallDir) })
    Set-UserPathEntries $kept
    Write-Host 'Removed. Open a new terminal for the PATH change to apply.'
    return
}

$arch = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
if ($arch -ne 'AMD64') {
    throw "This build is for 64-bit Intel or AMD Windows. This PC reports '$arch'. Nothing was changed."
}

Write-Host 'Pumpkin-Shell for Windows'
Write-Host 'Only the commands that run on Windows today are included. The sandbox (kiro, doctor) is Linux-only until Phase 16.'
Write-Host ''
Write-Host 'This will:'
Write-Host "  - copy pumpkin-shell.exe, LICENSE and README.md to $InstallDir"
Write-Host "  - add $InstallDir to your user PATH"
Write-Host 'It does not need administrator rights, and it installs no service and no firewall rules.'
Write-Host ''

$work = Join-Path ([IO.Path]::GetTempPath()) ('pks-install-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
try {
    $zip = Join-Path $work $zipName
    $hashFile = "$zip.sha256"
    $bundle = "$zip.sigstore.json"
    $cosign = Get-Command cosign -ErrorAction SilentlyContinue

    if ($Source -ne '') {
        foreach ($f in @($zipName, "$zipName.sha256")) {
            $from = Join-Path $Source $f
            if (-not (Test-Path -LiteralPath $from)) { throw "Missing $from" }
            Copy-Item -LiteralPath $from -Destination $work
        }
        $bundleFrom = Join-Path $Source "$zipName.sigstore.json"
        if (Test-Path -LiteralPath $bundleFrom) { Copy-Item -LiteralPath $bundleFrom -Destination $work }
    } else {
        $base = if ($Version -eq 'latest') { "https://github.com/$repo/releases/latest/download" } else { "https://github.com/$repo/releases/download/v$Version" }
        Write-Host "Downloading $zipName from $base"
        Invoke-WebRequest -UseBasicParsing -Uri "$base/$zipName" -OutFile $zip
        Invoke-WebRequest -UseBasicParsing -Uri "$base/$zipName.sha256" -OutFile $hashFile
        if ($cosign) {
            Invoke-WebRequest -UseBasicParsing -Uri "$base/$zipName.sigstore.json" -OutFile $bundle
        }
    }

    # Check 1: SHA-256.
    $line = (Get-Content -LiteralPath $hashFile -TotalCount 1)
    $expected = ($line -split '\s+')[0]
    if ($expected -notmatch '^[0-9a-fA-F]{64}$') { throw 'The .sha256 file does not hold a SHA-256 hash. Nothing was installed.' }
    $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $zip).Hash
    if ($actual -ine $expected) {
        throw "SHA-256 does not match (expected $expected, got $actual). Nothing was installed."
    }
    Write-Host 'SHA-256 matches.'

    # Check 2: Sigstore.
    if ($cosign) {
        if (-not (Test-Path -LiteralPath $bundle)) { throw 'cosign is installed but the Sigstore bundle is missing. Nothing was installed.' }
        & $cosign.Source verify-blob --bundle $bundle --certificate-identity-regexp $identity --certificate-oidc-issuer $issuer $zip
        if ($LASTEXITCODE -ne 0) { throw 'The Sigstore check failed. Nothing was installed.' }
        Write-Host 'Sigstore check passed: built by this project''s release workflow.'
    } else {
        Write-Warning 'cosign is not installed, so the origin of this file was NOT proven. Only the hash was checked.'
        if (-not $AllowHashOnly) {
            if ($Yes) { throw 'Refusing to install with only a hash check while -Yes is set. Install cosign, or add -AllowHashOnly.' }
            if (-not (Confirm-Step 'Install with only the hash check?')) { throw 'Stopped. Nothing was installed.' }
        }
    }

    # Check 3: only the expected files.
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $extract = Join-Path $work 'extract'
    New-Item -ItemType Directory -Path $extract | Out-Null
    $archive = [System.IO.Compression.ZipFile]::OpenRead($zip)
    try {
        foreach ($entry in $archive.Entries) {
            if ($allowedEntries -notcontains $entry.FullName) {
                throw "The zip holds an unexpected entry '$($entry.FullName)'. Nothing was installed."
            }
        }
        if (-not ($archive.Entries | Where-Object { $_.FullName -eq 'pumpkin-shell.exe' })) {
            throw 'The zip has no pumpkin-shell.exe. Nothing was installed.'
        }
        foreach ($entry in $archive.Entries) {
            [System.IO.Compression.ZipFileExtensions]::ExtractToFile($entry, (Join-Path $extract $entry.FullName), $false)
        }
    } finally {
        $archive.Dispose()
    }

    if (-not (Confirm-Step "Install to $InstallDir and add it to your user PATH?")) {
        Write-Host 'Nothing changed.'
        return
    }

    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    foreach ($name in $allowedEntries) {
        $from = Join-Path $extract $name
        if (Test-Path -LiteralPath $from) { Copy-Item -LiteralPath $from -Destination (Join-Path $InstallDir $name) -Force }
    }
    Set-Content -LiteralPath $marker -Value 'Installed by Pumpkin-Shell install.ps1. Remove with install.ps1 -Uninstall.'

    $entries = @(Get-UserPathEntries)
    if (-not ($entries | Where-Object { Test-SameDir $_ $InstallDir })) {
        Set-UserPathEntries ($entries + $InstallDir)
    }
    $env:Path = "$env:Path;$InstallDir"

    $exe = Join-Path $InstallDir 'pumpkin-shell.exe'
    try {
        $reported = & $exe --version
        Write-Host "Installed: $reported"
    } catch {
        Write-Warning "Installed, but running '$exe --version' failed: $($_.Exception.Message)"
    }
    Write-Host 'Open a new terminal so the PATH change applies.'
} finally {
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}
