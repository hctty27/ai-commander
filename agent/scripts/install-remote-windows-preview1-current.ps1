# AI Commander approved current-release installer - ordinary Windows x64 account only.
[CmdletBinding()]
param(
    [string]$Root = (Join-Path $env:USERPROFILE 'aic-allowed'),
    [string]$Prefix = (Join-Path $env:LOCALAPPDATA 'ai-commander'),
    [string]$Name = $env:COMPUTERNAME,
    [switch]$InstallOnly,
    [string]$PackageFile
)
$ErrorActionPreference = 'Stop'
# Only explicitly approved release packages may be used. Never fetch GitHub latest.
# Add a row only after verifying the entire release. Cas means that exact
# native artifact checks --from-sha256 under its exclusive state lock.
$approved = @(
    @{ Version='v0.1.0-preview.1'; Sha='4d1c45ff7bcd1b602fb86aa7b4e88c41bad83d20f63ce01698e89581e4d99b7f'; Cas=$false }
)
$targetVersion = 'v0.1.0-preview.1'
$targetAgentHash = '4d1c45ff7bcd1b602fb86aa7b4e88c41bad83d20f63ce01698e89581e4d99b7f'
$targetAgentLength = 9775616
$packageLength = 4072685
$targetSource = '8cb9acc6be7aabbec2d2e071ab0af112ac02741c'
function CompareNumber([string]$a,[string]$b) {
    if ($a.Length -lt $b.Length) { return -1 }
    if ($a.Length -gt $b.Length) { return 1 }
    return [Math]::Sign([StringComparer]::Ordinal.Compare($a,$b))
}
function ParseVersion([string]$v) {
    if ($v -cnotmatch '^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$') {
        throw 'Invalid approved release SemVer.'
    }
    $core = @($Matches[1],$Matches[2],$Matches[3])
    $pre = @()
    if ($Matches[4]) { $pre = @($Matches[4].Split('.')) }
    foreach($id in $pre){ if($id -cmatch '^0[0-9]+$'){throw 'Invalid numeric prerelease identifier.'} }
    return @{ Core=$core; Pre=$pre }
}
function CompareVersion([string]$a,[string]$b) {
    $av=ParseVersion $a; $bv=ParseVersion $b
    for($i=0;$i -lt 3;$i++){ $cmp=CompareNumber $av.Core[$i] $bv.Core[$i]; if($cmp){return $cmp} }
    if($av.Pre.Count -eq 0){ if($bv.Pre.Count -eq 0){return 0}; return 1 }
    if($bv.Pre.Count -eq 0){return -1}
    for($i=0;$i -lt [Math]::Min($av.Pre.Count,$bv.Pre.Count);$i++){
        $x=$av.Pre[$i]; $y=$bv.Pre[$i]
        if($x -cmatch '^[0-9]+$'){
            if($y -cmatch '^[0-9]+$'){$cmp=CompareNumber $x $y}else{$cmp=-1}
        }elseif($y -cmatch '^[0-9]+$'){$cmp=1}else{$cmp=[Math]::Sign([StringComparer]::Ordinal.Compare($x,$y))}
        if($cmp){return $cmp}
    }
    return [Math]::Sign($av.Pre.Count-$bv.Pre.Count)
}
function ApprovedByHash([string]$digest) {
    $rows=@($approved | Where-Object {$_.Sha -ceq $digest})
    if($rows.Count -ne 1){throw 'Unknown or ambiguous installed executable digest; use the separately verified manual process.'}
    return $rows[0]
}
$target=ApprovedByHash $targetAgentHash
$null=ParseVersion $target.Version
if($target.Version -cne $targetVersion){throw 'Target release pin mismatch.'}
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
function PlainLocalFile([string]$file,[long]$maxBytes) {
    $item=Get-Item -LiteralPath $file -Force -ErrorAction Stop
    if($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $item.Length -gt $maxBytes){
        throw 'Expected a bounded regular installation file.'
    }
    return $item
}
function ReadLaunchJson([string]$file,[long]$maxBytes) {
    $null=PlainLocalFile $file $maxBytes
    $stream=[IO.File]::Open($file,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try {
        if($stream.Length -gt $maxBytes){throw 'Installation metadata exceeds size bound.'}
        $reader=[IO.StreamReader]::new($stream,[Text.UTF8Encoding]::new($false,$true),$false)
        try{return ($reader.ReadToEnd() | ConvertFrom-Json -ErrorAction Stop)}
        finally{$reader.Dispose()}
    } finally {$stream.Dispose()}
}
$Prefix = FixedLocalPath $Prefix
$installed = Join-Path $Prefix 'agent.exe'
$operation='INSTALL'
$fromHash=$null
if (Test-Path -LiteralPath $Prefix) {
    # Existing installation's own local policy is authoritative.
    $null=PlainLocalFile $installed 512MB
    $launch=ReadLaunchJson (Join-Path $Prefix 'launch.json') 2MB
    if($launch.version -ne 1 -or $launch.sha256 -cnotmatch '^[0-9a-f]{64}$'){
        throw 'Invalid installed launch metadata; nothing changed.'
    }
    $actual=FileSha256 $installed
    $observed=ApprovedByHash $actual
    $journalPath=Join-Path $Prefix '.upgrade.json'
    if(Test-Path -LiteralPath $journalPath){
        $journal=ReadLaunchJson $journalPath (2MB+1024)
        if($journal.new_sha256 -cne $targetAgentHash -or $journal.old.version -ne 1 -or $journal.old.sha256 -cnotmatch '^[0-9a-f]{64}$'){
            throw 'Interrupted upgrade requires its exact independently verified target artifact; nothing changed.'
        }
        $old=ApprovedByHash $journal.old.sha256
        if((CompareVersion $old.Version $target.Version) -ge 0 -or -not $target.Cas){
            throw 'Interrupted upgrade requires the separately verified native recovery process.'
        }
        if($launch.sha256 -cne $journal.old.sha256 -and $launch.sha256 -cne $targetAgentHash){throw 'Unexpected interrupted launch state.'}
        if($actual -cne $journal.old.sha256 -and $actual -cne $targetAgentHash){throw 'Unexpected interrupted executable state.'}
        if($launch.sha256 -ceq $targetAgentHash -and $actual -cne $targetAgentHash){throw 'Unexpected interrupted executable state.'}
        $fromHash=$actual
        $operation='RECOVER'
        Write-Host "Incomplete upgrade from $($old.Version) to $targetVersion."
        Write-Host 'Recovery uses the exact verified target and preserves local policy and pairing. Stop this device manually first.'
    } else {
        if($actual -cne $launch.sha256){throw 'Installed executable checksum differs from launch metadata; nothing changed.'}
        $cmp=CompareVersion $observed.Version $target.Version
        if($cmp -eq 0){
            if($actual -cne $targetAgentHash){throw 'Same release version has different artifact bytes; no repack or overwrite allowed.'}
            Write-Host "AI Commander $targetVersion is already up to date. Nothing changed."
            return
        }
        if($cmp -gt 0){throw 'Installed version is newer than this approved target; downgrade refused.'}
        if(-not $target.Cas){throw 'Approved target lacks native atomic upgrade guard; use the separately verified manual process.'}
        $fromHash=$actual
        $operation='UPGRADE'
        Write-Host "AI Commander update available: $($observed.Version) -> $targetVersion"
        Write-Host 'Existing pairing, root, device name and local permissions will be preserved. Stop this device manually first.'
        Write-Host 'No automatic task/service stop, restart, registration or permission changes.'
    }
} else {
    $Root = FixedLocalPath $Root
    if ($Root -ieq $Prefix -or $Root.StartsWith($Prefix+'\',[StringComparison]::OrdinalIgnoreCase) -or $Prefix.StartsWith($Root+'\',[StringComparison]::OrdinalIgnoreCase)) {
        throw 'Installation prefix and authorized root must not overlap.'
    }
    if (-not (Test-Path -LiteralPath ([IO.Path]::GetDirectoryName($Prefix)) -PathType Container)) { throw 'Installation parent must exist.' }
    if (-not (Test-Path -LiteralPath ([IO.Path]::GetDirectoryName($Root)) -PathType Container)) { throw 'Authorized root parent must exist.' }
    if ([string]::IsNullOrWhiteSpace($Name) -or $Name.Length -gt 64 -or $Name -match '[\x00-\x1f\x7f]') { throw 'Choose a nonempty device name (max 64 characters).' }
    Write-Host "AI Commander $targetVersion - Windows x64"
    Write-Host "Relay: $relay"
    Write-Host "Device: $Name"
    Write-Host "Authorized read-only root: $Root"
    Write-Host "Installation location: $Prefix"
    Write-Host 'No approved shell commands, writes, background service, or automatic upgrade.'
    Write-Host 'The installed agent will start in the foreground for manual pairing unless InstallOnly is selected.'
    Write-Host 'Unattended Windows reboot has NOT been verified.'
}
if ((Read-Host "Type $operation to continue") -cne $operation) { throw 'Cancelled; nothing changed.' }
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
    if ((Get-Item -LiteralPath $zip).Length -ne $packageLength -or (FileSha256 $zip) -ine $packageHash) {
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
    if (('source_commit='+$targetSource) -cnotin $info -or 'windows_unattended_reboot_verified=false' -cnotin $info) { throw 'Unexpected package build information.' }
    if ($hashes['agent.exe'] -cne $targetAgentHash -or (Get-Item -LiteralPath (Join-Path $stage 'agent.exe')).Length -ne $targetAgentLength) {
        throw 'Approved executable pin mismatch; nothing changed.'
    }
    # Native installer independently reopens and validates the actual artifact,
    # prefix, root, ACL and policy. Upgrades compare the observed actual SHA under lock.
    $null = FixedLocalPath $Prefix
    $agent = Join-Path $stage 'agent.exe'
    if($operation -ceq 'INSTALL'){
        $null = FixedLocalPath $Root
        if (Test-Path -LiteralPath $Prefix) { throw 'Installation appeared during download; refusing overwrite.' }
        if (-not (Test-Path -LiteralPath $Root)) {
            New-Item -ItemType Directory -Path $Root -ErrorAction Stop | Out-Null
        }
        & $agent install --prefix $Prefix --sha256 $targetAgentHash --relay $relay --root $Root --name $Name --allow-remote-https
        if ($LASTEXITCODE -ne 0) { throw 'Native installation refused; inspect the message above.' }
    } else {
        $upgradeError='Native upgrade refused or was interrupted. Do not reinstall, force-stop or delete the journal. If a journal exists, retry the exact approved target using its recovery process.'
        try {
            & $agent upgrade --prefix $Prefix --sha256 $targetAgentHash --from-sha256 $fromHash
            if ($LASTEXITCODE -ne 0) { throw $upgradeError }
        } catch { throw $upgradeError }
    }
    if ((FileSha256 $installed) -cne $targetAgentHash) { throw 'Installed executable checksum mismatch.' }
    if($operation -ceq 'INSTALL'){
        Write-Host "Installed verified agent: $installed"
    } else {
        Write-Host "Updated verified agent to $targetVersion. Pairing and local policy retained. Start the stopped device manually when ready."
    }
} finally {
    # Remove only this unique download directory; never delete install or authorized root.
    Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction Stop
}
if ($operation -ceq 'INSTALL' -and -not $InstallOnly) {
    Write-Host 'Verify the pairing code and device name in https://ai-commander.hcsi.cc/'
    Write-Host 'Ctrl+C stops foreground operation. No automatic boot task has been registered.'
    & $installed remote
    if ($LASTEXITCODE -ne 0) { throw 'Foreground agent stopped with an error; the verified installation is retained.' }
}
