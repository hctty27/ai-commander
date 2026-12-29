# AI Commander preview.1 online installer - ordinary Windows x64 account only.
[CmdletBinding()]
param(
    [string]$Root = (Join-Path $env:USERPROFILE 'aic-allowed'),
    [string]$Prefix = (Join-Path $env:LOCALAPPDATA 'ai-commander'),
    [string]$Name = $env:COMPUTERNAME,
    [switch]$InstallOnly,
    [string]$PackageFile
)
$ErrorActionPreference = 'Stop'
$packageUrl = 'https://github.com/hctty27/ai-commander/releases/download/v0.1.0-preview.1/ai-commander-v0.1.0-preview.1-windows-x64-agent.zip'
$packageHash = 'c3c5f0aa3d06437360092e0273970fe20fcd4e9b79d46a17c08562e1a781f9f8'
$relay = 'https://ai-commander.hcsi.cc'
if ($env:OS -ne 'Windows_NT' -or $env:PROCESSOR_ARCHITECTURE -ne 'AMD64' -or -not [Environment]::Is64BitProcess) {
    throw 'Use native x64 Windows PowerShell on an x64 Windows system.'
}
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -or
    @($identity.Groups | Where-Object {$_.Value -eq 'S-1-5-32-544'}).Count -gt 0 -or
    $identity.User.Value -in @('S-1-5-18','S-1-5-19','S-1-5-20')) {
    throw 'Use an existing dedicated ordinary non-administrator account. No elevation is needed.'
}
function FileSha256([string]$file) {
    $algorithm = [Security.Cryptography.SHA256]::Create()
    try {
        $stream = [IO.File]::Open($file,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
        try { return [BitConverter]::ToString($algorithm.ComputeHash($stream)).Replace('-','').ToLowerInvariant() }
        finally { $stream.Dispose() }
    } finally { $algorithm.Dispose() }
}
function FixedLocalPath([string]$path) {
    if ($path -notmatch '^[A-Za-z]:\\[^\\]' -or $path -match '[%:][^\\]*:' -or $path.Contains('%')) {
        throw 'Use an absolute local drive path.'
    }
    $full = [IO.Path]::GetFullPath($path).TrimEnd('\')
    if ($full.Length -le 3 -or $full -ine $path.TrimEnd('\') -or $full.Substring(2).Contains(':')) {
        throw 'Use an exact local directory, not a drive root or alternate stream.'
    }
    $drive = New-Object IO.DriveInfo($full.Substring(0,3))
    if ($drive.DriveType -ne 'Fixed' -or $drive.DriveFormat -ne 'NTFS') { throw 'Fixed local NTFS required.' }
    $cursor = $full
    while ($cursor) {
        $item = Get-Item -LiteralPath $cursor -Force -ErrorAction SilentlyContinue
        if ($item -and ((-not $item.PSIsContainer) -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint))) {
            throw 'Directory must not be a reparse point or file.'
        }
        $cursor = [IO.Path]::GetDirectoryName($cursor)
    }
    return $full
}
$Root = FixedLocalPath $Root
$Prefix = FixedLocalPath $Prefix
if ($Root -ieq $Prefix -or $Root.StartsWith($Prefix+'\',[StringComparison]::OrdinalIgnoreCase) -or $Prefix.StartsWith($Root+'\',[StringComparison]::OrdinalIgnoreCase)) {
    throw 'Installation prefix and authorized root must not overlap.'
}
if (Test-Path -LiteralPath $Prefix) { throw 'Installation already exists. Use the separate stopped upgrade process.' }
if (-not (Test-Path -LiteralPath ([IO.Path]::GetDirectoryName($Prefix)) -PathType Container)) { throw 'Installation parent must exist.' }
if (-not (Test-Path -LiteralPath ([IO.Path]::GetDirectoryName($Root)) -PathType Container)) { throw 'Authorized root parent must exist.' }
if ([string]::IsNullOrWhiteSpace($Name) -or $Name.Length -gt 64 -or $Name -match '[\x00-\x1f\x7f]') { throw 'Choose a nonempty device name (max 64 characters).' }
Write-Host "AI Commander v0.1.0-preview.1 - Windows x64"
Write-Host "Relay: $relay"
Write-Host "Device: $Name"
Write-Host "Authorized read-only root: $Root"
Write-Host "Installation location: $Prefix"
Write-Host 'No approved shell commands, writes, background service, or automatic upgrade.'
Write-Host 'The installed agent will start in the foreground for manual pairing unless InstallOnly is selected.'
Write-Host 'Unattended Windows reboot has NOT been verified.'
if ((Read-Host 'Type INSTALL to continue') -cne 'INSTALL') { throw 'Cancelled; nothing installed.' }
$tempBase = FixedLocalPath $env:LOCALAPPDATA
$stage = Join-Path $tempBase ('aic-download-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $stage -ErrorAction Stop | Out-Null
try {
    $zip = Join-Path $stage 'package.zip'
    if ($PackageFile) {
        Copy-Item -LiteralPath $PackageFile -Destination $zip
    } else {
        Invoke-WebRequest -Uri $packageUrl -UseBasicParsing -OutFile $zip -TimeoutSec 120 -MaximumRedirection 5
    }
    if ((Get-Item -LiteralPath $zip).Length -ne 4072685 -or (FileSha256 $zip) -ine $packageHash) {
        throw 'Published package checksum mismatch; nothing installed.'
    }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $expected = @('agent.exe','windows-boot-task.ps1','windows-device-install.md','LICENSE','PREVIEW-NOTES.md','BUILD-INFO.txt','SHA256SUMS')
    $archive = [IO.Compression.ZipFile]::OpenRead($zip)
    try {
        $seen = @{}
        if ($archive.Entries.Count -ne $expected.Count) { throw 'Unexpected archive entry count.' }
        foreach ($entry in $archive.Entries) {
            if ($entry.FullName -cnotin $expected -or $seen.ContainsKey($entry.FullName) -or $entry.Length -gt 32MB) {
                throw 'Unexpected archive member.'
            }
            $seen[$entry.FullName] = $true
            $output = Join-Path $stage $entry.FullName
            $src = $entry.Open()
            try {
                $dst = [IO.File]::Open($output,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
                try { $src.CopyTo($dst) } finally { $dst.Dispose() }
            } finally { $src.Dispose() }
        }
    } finally { $archive.Dispose() }
    $hashes = @{}
    foreach ($line in Get-Content -LiteralPath (Join-Path $stage 'SHA256SUMS')) {
        if ($line -cnotmatch '^([0-9a-f]{64}) \*([A-Za-z0-9._-]+)$') { throw 'Invalid inner checksum manifest.' }
        $hash = $Matches[1]; $file = $Matches[2]
        if ($file -cnotin $expected -or $file -ceq 'SHA256SUMS' -or $hashes.ContainsKey($file)) { throw 'Unexpected manifest entry.' }
        $hashes[$file] = $hash
        if ((FileSha256 (Join-Path $stage $file)) -ine $hash) { throw 'Package member checksum mismatch.' }
    }
    if ($hashes.Count -ne 6 -or -not $hashes.ContainsKey('agent.exe')) { throw 'Incomplete inner manifest.' }
    $info = Get-Content -LiteralPath (Join-Path $stage 'BUILD-INFO.txt')
    if ('source_commit=8cb9acc6be7aabbec2d2e071ab0af112ac02741c' -cnotin $info -or 'windows_unattended_reboot_verified=false' -cnotin $info) { throw 'Unexpected package build information.' }
    # Check the paths again after the download. Native installer independently
    # validates the opened artifact, prefix, root, ACLs and the local policy.
    $null = FixedLocalPath $Root
    $null = FixedLocalPath $Prefix
    if (Test-Path -LiteralPath $Prefix) { throw 'Installation appeared during download; refusing overwrite.' }
    if (-not (Test-Path -LiteralPath $Root)) {
        New-Item -ItemType Directory -Path $Root -ErrorAction Stop | Out-Null
    }
    $agent = Join-Path $stage 'agent.exe'
    & $agent install --prefix $Prefix --sha256 $hashes['agent.exe'] --relay $relay --root $Root --name $Name --allow-remote-https
    if ($LASTEXITCODE -ne 0) { throw 'Native installation refused; inspect the message above.' }
    $installed = Join-Path $Prefix 'agent.exe'
    if ((FileSha256 $installed) -ine $hashes['agent.exe']) { throw 'Installed executable checksum mismatch.' }
    Write-Host "Installed verified agent: $installed"
} finally {
    # Remove only this unique download directory; never delete install or authorized root.
    Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction Stop
}
if (-not $InstallOnly) {
    Write-Host 'Verify the pairing code and device name in https://ai-commander.hcsi.cc/'
    Write-Host 'Ctrl+C stops foreground operation. No automatic boot task has been registered.'
    & $installed remote
    if ($LASTEXITCODE -ne 0) { throw 'Foreground agent stopped with an error; the verified installation is retained.' }
}
