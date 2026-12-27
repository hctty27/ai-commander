# AI Commander current v2 persistent installer. Exact approved v0.1.0 release pins.
[CmdletBinding()]
param(
    [string]$Root,
    [string]$Prefix = (Join-Path $env:LOCALAPPDATA 'ai-commander'),
    [string]$Name = $env:COMPUTERNAME,
    [switch]$InstallOnly,
    [switch]$ForegroundOnly,
    [switch]$AllowWrite,
    [string[]]$AdditionalReadRoot=@(),
    [string[]]$AdditionalWriteRoot=@(),
    [string[]]$AllowCommand=@(),
    [string[]]$ReviewCommand=@(),
    [string]$PackageFile
)
$ErrorActionPreference = 'Stop'
# Only explicitly approved release packages may be used. Never fetch GitHub latest.
# Add a row only after verifying the entire release. Cas means that exact
# native artifact checks --from-sha256 under its exclusive state lock.
# MultiRoot requires a verified native v2 launch-policy artifact. Boot and
# MultiRoot must each be evidenced for the exact package; this current frozen
# preview pin deliberately supports neither capability.
$approved = @(
    @{ Version='v0.1.0-preview.1'; Sha='4d1c45ff7bcd1b602fb86aa7b4e88c41bad83d20f63ce01698e89581e4d99b7f'; Cas=$false; Boot=$false; MultiRoot=$false; HelperSha='' }
    @{ Version='v0.1.0'; Sha='8fa950cc0c5d2068d21aa393f8e2b39fa301ac389a81d0c7ca06248e59f00056'; Cas=$true; Boot=$true; MultiRoot=$true; HelperSha='acfced3b76d2d09e76cd2ccb12cf499a4a4ff5ce5a44ee88d581c2c388640461' }
)
$targetVersion = 'v0.1.0'
$targetAgentHash = '8fa950cc0c5d2068d21aa393f8e2b39fa301ac389a81d0c7ca06248e59f00056'
$targetAgentLength = 9935872
$packageLength = 4126914
$targetSource = 'f7c87d15f7a38c9751c14072fff0db469e11962e'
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
$packageUrl = 'https://github.com/hctty27/ai-commander/releases/download/v0.1.0/ai-commander-v0.1.0-windows-x64-agent.zip'
$packageHash = '344acbb52999e7de7498b78eadec93d46ac7478cf4ae6ccc0fbae17ad5b07673'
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

function PathsOverlap([string]$a,[string]$b) {
    return ($a -ieq $b -or $a.StartsWith($b+'\',[StringComparison]::OrdinalIgnoreCase) -or $b.StartsWith($a+'\',[StringComparison]::OrdinalIgnoreCase))
}
function ExistingAuthorizedDirectory([string]$path) {
    $fixed=FixedLocalPath $path
    if(-not(Test-Path -LiteralPath $fixed -PathType Container)){throw 'Select an existing authorized directory; setup will not create a substitute.'}
    return $fixed
}
function ConfirmRootSet([string]$primary,[string]$prefix,[object[]]$additional) {
    if($additional.Count -gt 31){throw 'At most 32 authorized directories including the primary are supported.'}
    $seen=@(ExistingAuthorizedDirectory $primary)
    if(PathsOverlap $seen[0] $prefix){throw 'Installation prefix and authorized root must not overlap. Choose disjoint locations.'}
    foreach($grant in $additional){
        if($grant.writable -isnot [bool]){throw 'Invalid selected root permission.'}
        $actual=ExistingAuthorizedDirectory $grant.path
        if($actual -ine $grant.path){throw 'Authorized directory spelling changed.'}
        if(PathsOverlap $actual $prefix){throw 'Additional root overlaps installation prefix.'}
        foreach($previous in $seen){
            if(PathsOverlap $actual $previous){throw 'Authorized directories must be distinct and nonoverlapping.'}
        }
        $seen+= $actual
    }
    # Native installation also validates canonical paths, fixed NTFS
    # capabilities/identity and overlap against protected state/executable.
}
function AssertLaunchShape($record) {
    if($null -eq $record -or ($record.version -isnot [int] -and $record.version -isnot [long]) -or $record.version -notin @(1,2) -or $record.sha256 -isnot [string] -or $record.sha256 -cnotmatch '^[0-9a-f]{64}$'){
        throw 'Invalid installed launch metadata; nothing changed.'
    }
    if($record.root -isnot [string] -or $record.name -isnot [string] -or $record.relay -isnot [string] -or $record.allow_write -isnot [bool] -or $record.commands -isnot [Array]){throw 'Invalid installed authorization shape; nothing changed.'}
    $commands=@($record.commands)
    if($record.PSObject.Properties['review_commands']){
        if($record.review_commands -isnot [Array]){throw 'Invalid saved review command list.'}
        $commands+= @($record.review_commands)
    }
    if($record.PSObject.Properties['allow_remote_https'] -and $record.allow_remote_https -isnot [bool]){throw 'Invalid saved relay permission.'}
    foreach($command in $commands){
        if($null -eq $command -or $command -isnot [string]){throw 'Invalid saved exact command.'}
    }
    $hasRoots=$null -ne $record.PSObject.Properties['additional_roots']
    $rows=@()
    if($hasRoots){
        if($record.additional_roots -isnot [Array]){throw 'Invalid saved additional root list.'}
        $rows=@($record.additional_roots)
    }
    if(($record.version -eq 1 -and $rows.Count -ne 0) -or ($record.version -eq 2 -and ($rows.Count -lt 1 -or $rows.Count -gt 31))){
        throw 'Invalid installed launch policy version or root count.'
    }
    foreach($row in $rows){
        if($null -eq $row -or @($row.PSObject.Properties).Count -ne 2 -or @($row.PSObject.Properties.Name) -cnotcontains 'path' -or @($row.PSObject.Properties.Name) -cnotcontains 'writable' -or $row.path -isnot [string] -or $row.path -cnotmatch '^\\\\\?\\[A-Za-z]:\\[^\\]' -or $row.writable -isnot [bool]){
            throw 'Invalid saved additional root authorization.'
        }
    }
}
function PolicySnapshot($record) {
    AssertLaunchShape $record
    $rows=@()
    if($record.PSObject.Properties['additional_roots']){
        foreach($row in $record.additional_roots){$rows+= [ordered]@{path=$row.path;writable=$row.writable}}
    }
    $reviews=@()
    if($record.PSObject.Properties['review_commands']){$reviews=@($record.review_commands)}
    $snapshot=[ordered]@{version=$record.version;relay=$record.relay;root=$record.root;name=$record.name;allow_write=$record.allow_write;allow_remote_https=[bool]$record.allow_remote_https;commands=@($record.commands);review_commands=$reviews;additional_roots=$rows}
    return (ConvertTo-Json -InputObject $snapshot -Depth 6 -Compress)
}
function ConfirmArtifactPolicySupport($record,$artifact) {
    AssertLaunchShape $record
    if($record.version -eq 2 -and $artifact.MultiRoot -ne $true){throw 'Verified release does not support the existing multi-root policy; no change allowed.'}
}

$Prefix = FixedLocalPath $Prefix
$installed = Join-Path $Prefix 'agent.exe'
$operation='INSTALL'
$fromHash=$null
if (Test-Path -LiteralPath $Prefix) {
    # Existing installation's own local policy is authoritative.
    $null=PlainLocalFile $installed 512MB
    $launch=ReadLaunchJson (Join-Path $Prefix 'launch.json') 2MB
    AssertLaunchShape $launch
    foreach($flag in @('Root','Name','AllowWrite','AdditionalReadRoot','AdditionalWriteRoot','AllowCommand','ReviewCommand')){
        if($PSBoundParameters.ContainsKey($flag)){throw 'Existing local authorization is retained; repeat the installer without policy-selection arguments. No configuration change is performed.'}
    }
    $actual=FileSha256 $installed
    $observed=ApprovedByHash $actual
    $journalPath=Join-Path $Prefix '.upgrade.json'
    if(Test-Path -LiteralPath $journalPath){
        $journal=ReadLaunchJson $journalPath (2MB+1024)
        if($journal.new_sha256 -cne $targetAgentHash -or $journal.old.sha256 -cnotmatch '^[0-9a-f]{64}$'){
            throw 'Interrupted upgrade requires its exact independently verified target artifact; nothing changed.'
        }
        AssertLaunchShape $journal.old
        $old=ApprovedByHash $journal.old.sha256
        ConfirmArtifactPolicySupport $journal.old $old
        ConfirmArtifactPolicySupport $journal.old $target
        if((PolicySnapshot $launch) -cne (PolicySnapshot $journal.old)){throw 'Interrupted upgrade local policy differs from the journal; nothing changed.'}
        $priorPolicy=PolicySnapshot $journal.old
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
        ConfirmArtifactPolicySupport $launch $observed
        ConfirmArtifactPolicySupport $launch $target
        $priorPolicy=PolicySnapshot $launch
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
        Write-Host 'Existing pairing, all selected roots, device name and local permissions will be preserved. Stop this device manually first.'
        Write-Host 'No automatic task/service stop, restart, registration or permission changes.'
    }
} else {
    # Fresh installation only. Existing installs never prompt to change policy.
    if($InstallOnly -and $ForegroundOnly){throw 'Choose one installation mode.'}
    $persist = -not $InstallOnly -and -not $ForegroundOnly
    if(($AdditionalReadRoot.Count+$AdditionalWriteRoot.Count) -gt 0 -and $target.MultiRoot -ne $true){
        throw 'This independently pinned release does not support multiple authorized roots; no installation or elevation was attempted.'
    }
    if($persist -and (-not $target.Boot -or $target.HelperSha -cnotmatch '^[0-9a-f]{64}$')){
        throw 'This approved release does not yet contain the verified persistent-start helper. No installation or elevation was attempted.'
    }
    if($persist -and $PackageFile){throw 'Persistent setup must use the approved public release, not a local substitute.'}
    if($persist -and $identity.Name.Split('\')[0] -ine [Environment]::MachineName){throw 'Persistent boot requires an existing enabled local ordinary account; no account will be created or elevated.'}
    if([string]::IsNullOrWhiteSpace($Root)){
        Write-Host 'Choose the actual existing primary directory this ordinary account should expose. Only explicitly selected local NTFS directories are authorized.'
        $Root=Read-Host 'Authorized absolute directory (no default)'
    }
    $Root=ExistingAuthorizedDirectory $Root
    if(-not $InstallOnly -and -not $PSBoundParameters.ContainsKey('Prefix')){
        $selected=Read-Host "Installation prefix [$Prefix] (must be outside the authorized root)"
        if($selected){
            $Prefix=FixedLocalPath $selected
            $installed=Join-Path $Prefix 'agent.exe'
            if(Test-Path -LiteralPath $Prefix){throw 'That installation already exists. Invoke the current installer with its explicit prefix, not fresh setup.'}
        }
    }
    if(PathsOverlap $Root $Prefix){throw 'Installation prefix and authorized root must not overlap. Choose disjoint locations.'}
    if (-not (Test-Path -LiteralPath ([IO.Path]::GetDirectoryName($Prefix)) -PathType Container)) { throw 'Installation parent must exist.' }
    if ([string]::IsNullOrWhiteSpace($Name) -or $Name.Length -gt 64 -or $Name -match '[\x00-\x1f\x7f]') { throw 'Choose a nonempty device name (max 64 characters).' }
    if(-not $InstallOnly){
        if(-not $AllowWrite){
            $answer=Read-Host 'Type WRITE to approve writes in the primary directory (Enter keeps read-only)'
            if($answer -ceq 'WRITE'){$AllowWrite=$true}elseif($answer){throw 'Unrecognized write choice; nothing installed.'}
        }
        if($AllowCommand.Count+$ReviewCommand.Count -eq 0){
            while($true){
                $kind=Read-Host 'Exact local command approval: type REVIEW, DIRECT, or Enter for no more commands'
                if(-not $kind){break}
                if($kind -cnotin @('REVIEW','DIRECT')){throw 'Unrecognized command choice; nothing installed.'}
                $command=Read-Host 'Enter the exact command (not a wildcard)'
                if([string]::IsNullOrWhiteSpace($command)){throw 'Empty command not allowed.'}
                if($kind -ceq 'REVIEW'){$ReviewCommand+= $command}else{$AllowCommand+= $command}
                if($AllowCommand.Count+$ReviewCommand.Count -gt 128){throw 'Too many exact command approvals.'}
            }
        }
    }
    # Every additional directory is locally selected, read-only or explicitly
    # writable, never inferred from the primary directory or account home.
    # Explicit array arguments are read grants followed by write grants;
    # interactive selections retain the order the owner approved.
    $selectedRoots=@()
    foreach($path in $AdditionalReadRoot){$selectedRoots+= [pscustomobject]@{path=(ExistingAuthorizedDirectory $path);writable=$false}}
    foreach($path in $AdditionalWriteRoot){$selectedRoots+= [pscustomobject]@{path=(ExistingAuthorizedDirectory $path);writable=$true}}
    ConfirmRootSet $Root $Prefix $selectedRoots
    if($target.MultiRoot -eq $true -and -not $InstallOnly -and -not $PSBoundParameters.ContainsKey('AdditionalReadRoot') -and -not $PSBoundParameters.ContainsKey('AdditionalWriteRoot')){
        while($selectedRoots.Count -lt 31){
            $kind=Read-Host 'Additional directory: type READ, WRITE, or Enter for no more directories'
            if(-not $kind){break}
            if($kind -cnotin @('READ','WRITE')){throw 'Unrecognized directory permission; nothing installed.'}
            $path=Read-Host 'Existing authorized absolute directory (no default)'
            $selectedRoots+= [pscustomobject]@{path=(ExistingAuthorizedDirectory $path);writable=($kind -ceq 'WRITE')}
            ConfirmRootSet $Root $Prefix $selectedRoots
        }
    }
    if($selectedRoots.Count -gt 0 -and $target.MultiRoot -ne $true){throw 'Unapproved multi-root artifact; nothing installed.'}
    $expectedLaunchVersion=if($selectedRoots.Count -gt 0){2}else{1}
    ConfirmRootSet $Root $Prefix $selectedRoots
    $commandsAll=@($AllowCommand)+@($ReviewCommand)
    if($commandsAll.Count -gt 128){throw 'Too many exact command approvals.'}
    $seenCommands=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach($cmd in $commandsAll){
        if([string]::IsNullOrWhiteSpace($cmd) -or $cmd.Length -gt 8192 -or $cmd.Contains([char]0) -or -not $seenCommands.Add($cmd)){throw 'Invalid or duplicate exact local command.'}
    }
    Write-Host "AI Commander $targetVersion - Windows x64"
    Write-Host "Relay: $relay"
    Write-Host "Device: $Name"
    Write-Host "Primary authorized directory: $Root"
    Write-Host "Primary write allowed: $([bool]$AllowWrite)"
    foreach($grant in $selectedRoots){Write-Host "Additional authorized directory: $($grant.path); write allowed: $($grant.writable)"}
    if($selectedRoots.Count){
        Write-Host 'Additional directories support the verified secondary file-tool scope only. Other path-bearing operations remain limited to the primary directory.'
    }
    Write-Host 'Exact terminal commands run as this ordinary Windows account; selected file-tool directories are not an operating-system sandbox.'
    Write-Host "Installation location: $Prefix"
    foreach($cmd in $AllowCommand){Write-Host "Direct exact command: $cmd"}
    foreach($cmd in $ReviewCommand){Write-Host "Review-only exact command: $cmd"}
    Write-Host 'Commands outside the explicitly selected exact lists are not allowed. No new privileges are granted.'
    if($persist){
        Write-Host 'After you pair and stop the first ordinary-account console, setup can register and start an exact password-based BootTrigger task.'
        Write-Host 'A separate administrator consent, protected temporary verification stage, and the ordinary account password (local Task Scheduler prompt only) are required. No automatic rights grant or SYSTEM.'
        Write-Host 'An actual unattended Windows reboot has not been verified.'
        if((Read-Host 'Type BOOT to choose background startup after pairing') -cne 'BOOT'){throw 'Cancelled; nothing changed.'}
    }elseif($ForegroundOnly){Write-Host 'Explicit foreground-only mode; no boot task.'}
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
        if (Test-Path -LiteralPath $Prefix) { throw 'Installation appeared during download; refusing overwrite.' }
        ConfirmRootSet $Root $Prefix $selectedRoots
        if($persist -and $hashes['windows-boot-task.ps1'] -cne $target.HelperSha){throw 'Approved boot helper checksum mismatch; nothing installed.'}
        $installArgs=@('install','--prefix',$Prefix,'--sha256',$targetAgentHash,'--relay',$relay,'--root',$Root,'--name',$Name,'--allow-remote-https')
        if($AllowWrite){$installArgs+='--allow-write'}
        foreach($cmd in $AllowCommand){$installArgs+=@('--allow-command',$cmd)}
        foreach($cmd in $ReviewCommand){$installArgs+=@('--review-command',$cmd)}
        foreach($grant in $selectedRoots){
            $flag=if($grant.writable){'--allow-root-write'}else{'--allow-root-read'}
            $installArgs+=@($flag,$grant.path)
        }
        & $agent @installArgs
        if ($LASTEXITCODE -ne 0) { throw 'Native installation refused; inspect the message above.' }
        # Windows PowerShell native quoting can differ across hosts. Never
        # pair/start until the actual saved policy exactly matches approval.
        $saved=ReadLaunchJson (Join-Path $Prefix 'launch.json') 2MB
        ConfirmArtifactPolicySupport $saved $target
        if($saved.version -ne $expectedLaunchVersion){throw 'Saved launch-policy version differs from local approval; device was not started.'}
        $canonicalRoot='\\?\'+$Root
        if($saved.root -ine $canonicalRoot -or $saved.name -cne $Name -or $saved.relay -cne ($relay+'/') -or $saved.sha256 -cne $targetAgentHash -or $saved.allow_write -ne [bool]$AllowWrite -or $saved.allow_remote_https -ne $true){
            throw 'Stored native policy differs from local approval; device was not started. Use verified stopped recovery/uninstall instructions.'
        }
        $actualDirect=@($saved.commands)
        $actualReview=@()
        if($saved.PSObject.Properties['review_commands']){$actualReview=@($saved.review_commands)}
        if($actualDirect.Count -ne $AllowCommand.Count -or $actualReview.Count -ne $ReviewCommand.Count){throw 'Saved exact command count differs; device was not started.'}
        for($i=0;$i -lt $AllowCommand.Count;$i++){if($actualDirect[$i] -cne $AllowCommand[$i]){throw 'Saved direct command differs; device was not started.'}}
        for($i=0;$i -lt $ReviewCommand.Count;$i++){if($actualReview[$i] -cne $ReviewCommand[$i]){throw 'Saved review command differs; device was not started.'}}
        $actualRoots=@()
        if($saved.PSObject.Properties['additional_roots']){$actualRoots=@($saved.additional_roots)}
        if($actualRoots.Count -ne $selectedRoots.Count){throw 'Saved additional root count differs; device was not started.'}
        for($i=0;$i -lt $selectedRoots.Count;$i++){
            $expectedRoot='\\?\'+$selectedRoots[$i].path
            if($actualRoots[$i].path -ine $expectedRoot -or $actualRoots[$i].writable -ne $selectedRoots[$i].writable){
                throw 'Saved additional root or permission differs from local approval; device was not started.'
            }
        }
    } else {
        $upgradeError='Native upgrade refused or was interrupted. Do not reinstall, force-stop or delete the journal. If a journal exists, retry the exact approved target using its recovery process.'
        try {
            & $agent upgrade --prefix $Prefix --sha256 $targetAgentHash --from-sha256 $fromHash
            if ($LASTEXITCODE -ne 0) { throw $upgradeError }
        } catch { throw $upgradeError }
    }
    if ((FileSha256 $installed) -cne $targetAgentHash) { throw 'Installed executable checksum mismatch.' }
    if($operation -cne 'INSTALL'){
        $updated=ReadLaunchJson (Join-Path $Prefix 'launch.json') 2MB
        ConfirmArtifactPolicySupport $updated $target
        if($updated.sha256 -cne $targetAgentHash -or (PolicySnapshot $updated) -cne $priorPolicy){
            throw 'Native upgrade did not preserve the exact established local policy; do not start the device. Use verified stopped recovery instructions.'
        }
    }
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
    if(-not $persist){
        Write-Host 'Ctrl+C stops foreground operation. No automatic boot task has been registered.'
        & $installed remote
        if ($LASTEXITCODE -ne 0) { throw 'Foreground agent stopped with an error; the verified installation is retained.' }
        return
    }
    Write-Host 'A separate ordinary-account console will show pairing. Complete browser approval, wait for Device ready, then close only that console with Ctrl+C.'
    $child=Start-Process -FilePath $installed -ArgumentList @('remote') -WorkingDirectory $Prefix -PassThru
    $null=$child.Handle
    $child.WaitForExit()
    if((Read-Host 'Type PAIRED after you verified the device and stopped its pairing console') -cne 'PAIRED'){throw 'Boot setup cancelled. Installation and any pairing are retained; no task was registered.'}
    # Native refuses unpaired, running, altered or interrupted installation.
    $definitionLines=@(& $installed service --boot --prefix $Prefix)
    if($LASTEXITCODE -ne 0){throw 'Native paired stopped boot definition refused; no elevation or task registration occurred.'}
    $definitionText=$definitionLines -join [Environment]::NewLine
    $ordinaryStage=Join-Path (FixedLocalPath $env:LOCALAPPDATA) ('aic-boot-definition-'+[Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $ordinaryStage -ErrorAction Stop|Out-Null
    try{
        $definition=Join-Path $ordinaryStage 'boot.xml'
        [IO.File]::WriteAllText($definition,$definitionText,[Text.UTF8Encoding]::new($false))
        Write-Host "Ordinary account: $($identity.Name)"
        Write-Host "Installed image: $installed"
        Write-Host 'Administrator setup will independently download and verify the exact approved package into a temporary protected Program Files folder, register the paired resume-only boot task, and start it.'
        Write-Host 'The ordinary account must already have batch-logon permission. No account rights will be changed. The administrator helper will ask for exact task confirmation and local account password.'
        if((Read-Host 'Type ADMIN to authorize the separate Windows elevation prompt') -cne 'ADMIN'){throw 'Boot setup cancelled. Installation and pairing retained; no task registered.'}
        $plan=@{OwnerSid=$identity.User.Value;Definition=$definition;Url=$packageUrl;ArchiveHash=$packageHash;ArchiveLength=$packageLength;AgentHash=$targetAgentHash;HelperHash=$target.HelperSha}
        $encodedData=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(($plan|ConvertTo-Json -Compress)))
        $fixedBootstrap=@'
# Fixed elevated bootstrap. Dynamic values are data encoded independently,
# never concatenated into executable syntax. No ordinary-writable helper is
# executed elevated; the admin independently downloads exact public bytes.
$ErrorActionPreference='Stop'
$adminIdentity=[Security.Principal.WindowsIdentity]::GetCurrent()
$adminPrincipal=[Security.Principal.WindowsPrincipal]::new($adminIdentity)
if(-not $adminPrincipal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -or $adminIdentity.User.Value -in @('S-1-5-18','S-1-5-19','S-1-5-20') -or $adminIdentity.User.Value -eq $plan.OwnerSid){
    throw 'Separate interactive local administrator authorization required.'
}
if($plan.ArchiveHash -cnotmatch '^[0-9a-f]{64}$' -or $plan.AgentHash -cnotmatch '^[0-9a-f]{64}$' -or $plan.HelperHash -cnotmatch '^[0-9a-f]{64}$' -or $plan.Url -cnotmatch '^https://github\.com/hctty27/ai-commander/releases/download/v[0-9A-Za-z.+-]+/ai-commander-v[0-9A-Za-z.+-]+-windows-x64-agent\.zip$'){
    throw 'Invalid approved release pins.'
}
function VerifiedHash([string]$file){
    $sha=[Security.Cryptography.SHA256]::Create()
    try{
        $stream=[IO.File]::Open($file,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
        try{return [BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-','').ToLowerInvariant()}
        finally{$stream.Dispose()}
    }finally{$sha.Dispose()}
}
# Program Files is chosen by the elevated OS account, not the caller's TEMP.
# Refuse reparse paths or ancestor ACLs allowing untrusted removal/ownership.
$programFiles=[Environment]::GetFolderPath('ProgramFiles')
if([string]::IsNullOrWhiteSpace($programFiles) -or $programFiles -notmatch '^[A-Za-z]:\\[^\\]'){throw 'No trusted fixed Program Files directory.'}
$drive=[IO.DriveInfo]::new($programFiles.Substring(0,3))
if($drive.DriveType -ne 'Fixed' -or $drive.DriveFormat -ne 'NTFS'){throw 'Admin staging requires fixed local NTFS.'}
$trusted=@('S-1-5-18','S-1-5-32-544',$adminIdentity.User.Value)
try{$trusted+=([Security.Principal.NTAccount]::new('NT SERVICE','TrustedInstaller')).Translate([Security.Principal.SecurityIdentifier]).Value}catch{}
$cursor=$programFiles
while($cursor){
    $attr=[IO.File]::GetAttributes($cursor)
    if(($attr -band [IO.FileAttributes]::ReparsePoint) -or -not($attr -band [IO.FileAttributes]::Directory)){throw 'Unsafe admin staging ancestor.'}
    $acl=[IO.Directory]::GetAccessControl($cursor)
    $owner=$acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    if($owner -notin $trusted){throw 'Untrusted administrative staging ancestor owner.'}
    # Ancestors must not permit untrusted delete-child, delete, DACL/owner
    # changes. Program Files itself must additionally reject untrusted writes.
    $danger=0x000D0040
    if($cursor -ieq $programFiles){$danger=$danger -bor 0x6}
    foreach($ace in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
        if($ace.AccessControlType -eq 'Allow' -and -not($ace.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -and $ace.IdentityReference.Value -notin $trusted -and (([int]$ace.FileSystemRights -band $danger) -ne 0)){
            throw 'Untrusted write/delete authority on administrative staging ancestor.'
        }
    }
    $cursor=[IO.Path]::GetDirectoryName($cursor)
}
$stage=Join-Path $programFiles ('AI-Commander-Setup-'+[Guid]::NewGuid().ToString('N'))
$security=[Security.AccessControl.DirectorySecurity]::new()
$security.SetOwner($adminIdentity.User)
$security.SetAccessRuleProtection($true,$false)
$inherit=[Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit
foreach($sid in @($adminIdentity.User,[Security.Principal.SecurityIdentifier]::new('S-1-5-18'))){
    $security.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl',$inherit,[Security.AccessControl.PropagationFlags]::None,'Allow'))
}
if(Test-Path -LiteralPath $stage){throw 'Admin staging collision.'}
[IO.Directory]::CreateDirectory($stage,$security)|Out-Null
try{
    $actualAcl=[IO.Directory]::GetAccessControl($stage)
    $rules=@($actualAcl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
    if($actualAcl.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne $adminIdentity.User.Value -or -not $actualAcl.AreAccessRulesProtected -or $rules.Count -ne 2 -or ([IO.File]::GetAttributes($stage) -band [IO.FileAttributes]::ReparsePoint)){throw 'Admin staging ACL not exact.'}
    foreach($rule in $rules){
        if($rule.IsInherited -or $rule.AccessControlType -ne 'Allow' -or $rule.IdentityReference.Value -notin @($adminIdentity.User.Value,'S-1-5-18') -or $rule.FileSystemRights -ne [Security.AccessControl.FileSystemRights]::FullControl){throw 'Unexpected admin staging access rule.'}
    }
    # Do not inherit an ordinary user's module paths, temp, or home variables.
    # Add-Type and package extraction use this protected admin stage only.
    $env:TEMP=$stage;$env:TMP=$stage
    $env:USERPROFILE=[Environment]::GetFolderPath('UserProfile')
    $env:HOME=$env:USERPROFILE
    $env:APPDATA=[Environment]::GetFolderPath('ApplicationData')
    $env:LOCALAPPDATA=[Environment]::GetFolderPath('LocalApplicationData')
    $zip=Join-Path $stage 'package.zip'
    Invoke-WebRequest -Uri $plan.Url -UseBasicParsing -OutFile $zip -TimeoutSec 120 -MaximumRedirection 5
    if((Get-Item -LiteralPath $zip).Length -ne $plan.ArchiveLength -or (VerifiedHash $zip) -cne $plan.ArchiveHash){throw 'Approved archive failed independent elevated verification.'}
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archive=[IO.Compression.ZipFile]::OpenRead($zip)
    $helper=Join-Path $stage 'windows-boot-task.ps1'
    try{
        $members=@($archive.Entries|Where-Object {$_.FullName -ceq 'windows-boot-task.ps1'})
        if($members.Count -ne 1 -or $members[0].Length -gt 1MB){throw 'Invalid verified helper archive member.'}
        $src=$members[0].Open()
        try{
            $dst=[IO.File]::Open($helper,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
            try{$src.CopyTo($dst)}finally{$dst.Dispose()}
        }finally{$src.Dispose()}
    }finally{$archive.Dispose()}
    if((VerifiedHash $helper) -cne $plan.HelperHash){throw 'Approved helper failed independent elevated verification.'}
    # The ordinary user supplies only task DATA. Copy it into this protected
    # stage, bound size, reject DTD/entity and wrong owner SID before helper.
    $input=Get-Item -LiteralPath $plan.Definition -Force
    if($input.PSIsContainer -or $input.Length -gt 65536 -or ($input.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Unsafe task definition.'}
    $stream=[IO.File]::Open($input.FullName,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try{
        if($stream.Length -gt 65536){throw 'Unsafe task definition size.'}
        $reader=[IO.StreamReader]::new($stream,[Text.UTF8Encoding]::new($false,$true),$false)
        try{$raw=$reader.ReadToEnd()}finally{$reader.Dispose()}
    }finally{$stream.Dispose()}
    if($raw.Length -gt 65536 -or $raw -match '<!DOCTYPE|<!ENTITY'){throw 'Unsafe XML definition.'}
    $xml=[xml]$raw
    $ns=[Xml.XmlNamespaceManager]::new($xml.NameTable)
    $ns.AddNamespace('t','http://schemas.microsoft.com/windows/2004/02/mit/task')
    $owners=$xml.SelectNodes('/t:Task/t:Principals/t:Principal/t:UserId',$ns)
    if($owners.Count -ne 1 -or $owners[0].InnerText -cne $plan.OwnerSid){throw 'Task account changed since local approval.'}
    $definition=Join-Path $stage 'boot.xml'
    [IO.File]::WriteAllText($definition,$raw,[Text.UTF8Encoding]::new($false))
    # Only the independently pinned administrator-owned script runs elevated.
    # It independently verifies ordinary-owner executable, exact task, rights,
    # and asks the administrator YES plus local standard-account password.
    & $helper -Definition $definition -Sha256 $plan.AgentHash -Action InstallAndStart
}finally{
    Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction Stop
}
'@
        $prefixCode='$ErrorActionPreference=''Stop''; $env:PSModulePath=[IO.Path]::Combine($PSHOME,''Modules''); $env:Path=[Environment]::GetFolderPath(''System''); [IO.Directory]::SetCurrentDirectory([Environment]::GetFolderPath(''System'')); $plan=([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('''+$encodedData+'''))|ConvertFrom-Json)'
        $encodedCommand=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($prefixCode+[Environment]::NewLine+$fixedBootstrap))
        $powershell=[IO.Path]::Combine([Environment]::GetFolderPath('System'),'WindowsPowerShell\v1.0\powershell.exe')
        # Encoding transports fixed code + data safely through Windows command
        # line quoting. No execution-policy override or credential argument.
        if($encodedCommand.Length -gt 28000){throw 'Admin invocation exceeds the safe Windows command-line bound.'}
        $elevated=Start-Process -FilePath $powershell -Verb RunAs -ArgumentList @('-NoProfile','-EncodedCommand',$encodedCommand) -WorkingDirectory ([Environment]::GetFolderPath('System')) -PassThru
        $null=$elevated.Handle
        $elevated.WaitForExit()
        if($elevated.ExitCode -ne 0){throw 'Persistent task setup was refused or failed. Installation and pairing retained; inspect the exact task before retrying.'}
        Write-Host 'The administrator helper reported the exact task running. Confirm the device is online in the dashboard. Actual unattended reboot remains unverified.'
    }finally{
        Remove-Item -LiteralPath $ordinaryStage -Recurse -Force -ErrorAction Stop
    }
}
