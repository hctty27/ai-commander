# Future-only Windows OS-user lifecycle scaffold. Never serve this source as active alias until verified.
[CmdletBinding()]
param([switch]$ForegroundOnly)
$ErrorActionPreference='Stop'
# A future immutable reviewed package row may replace this exact null only
# after release approval. No CLI/environment override or latest lookup exists.
# The current v0.1.0 artifact and every previously published route are unchanged.
$approved = $null
if($null -eq $approved){throw 'No independently approved Windows OS-user lifecycle package. No prompt, download, installation, pairing or startup was attempted.'}
# The standard eventual one-click path includes automatic ordinary-account boot.
# Native v3 ready-and-owned-stop, boot XML and reconnect are not implemented
# in this candidate. Do not silently downgrade that default to foreground.
if(-not $ForegroundOnly){throw 'Verified automatic Windows OS-user startup is not available in this candidate. No prompt, download, installation, pairing or startup was attempted.'}
if($approved.ActiveForeground -ne $true){throw 'This exact approved package has no independently verified active OS-user foreground capability. Nothing was changed.'}
if($approved.Version -cnotmatch '^v[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?$' -or $approved.ArchiveSha -cnotmatch '^[a-f0-9]{64}$' -or $approved.AgentSha -cnotmatch '^[a-f0-9]{64}$' -or $approved.Source -cnotmatch '^[a-f0-9]{40}$' -or $approved.ArchiveLength -le 0 -or $approved.ArchiveLength -gt 512MB -or $approved.AgentLength -le 0 -or $approved.AgentLength -gt 512MB -or $approved.DormantOsUser -ne $true){throw 'Invalid independently approved dormant package row.'}
$expectedUrl='https://github.com/hctty27/ai-commander/releases/download/'+$approved.Version+'/ai-commander-'+$approved.Version+'-windows-x64-agent.zip'
if($approved.PackageUrl -cne $expectedUrl){throw 'Approved archive URL does not match exact immutable version.'}
$relayUri=[Uri]$approved.Relay
if(-not $relayUri.IsAbsoluteUri -or $relayUri.Scheme -cne 'https' -or $relayUri.UserInfo -or $relayUri.Query -or $relayUri.Fragment -or $relayUri.AbsolutePath -cne '/' -or $approved.Relay -cne $relayUri.GetLeftPart([UriPartial]::Authority)){throw 'Invalid exact approved HTTPS relay origin.'}
if($env:OS -ne 'Windows_NT' -or $env:PROCESSOR_ARCHITECTURE -ne 'AMD64' -or -not [Environment]::Is64BitProcess){throw 'Use native x64 Windows PowerShell under the intended ordinary account.'}
$id=[Security.Principal.WindowsIdentity]::GetCurrent()
$principal=[Security.Principal.WindowsPrincipal]::new($id)
if($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -or @($id.Groups|Where-Object {$_.Value -eq 'S-1-5-32-544'}).Count -gt 0 -or $id.User.Value -in @('S-1-5-18','S-1-5-19','S-1-5-20')){throw 'Use the intended ordinary non-administrator Windows account. No elevation is needed.'}
function FixedPath([string]$path){
    if([string]::IsNullOrWhiteSpace($path) -or $path -cnotmatch '^[A-Za-z]:\\[^\\]' -or $path.Contains('%') -or $path.Substring(2).Contains(':')){throw 'Expected ordinary absolute fixed local drive directory.'}
    $full=[IO.Path]::GetFullPath($path).TrimEnd('\')
    if($full.Length -le 3 -or $full -ine $path.TrimEnd('\')){throw 'Expected exact ordinary absolute directory.'}
    $drive=[IO.DriveInfo]::new($full.Substring(0,3))
    if($drive.DriveType -ne 'Fixed' -or $drive.DriveFormat -ne 'NTFS'){throw 'Fixed local NTFS installation required.'}
    $cursor=$full
    while($cursor){
        $item=Get-Item -LiteralPath $cursor -Force -ErrorAction SilentlyContinue
        if($item -and (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint))){throw 'Installation path cannot contain a reparse point or file.'}
        $cursor=[IO.Path]::GetDirectoryName($cursor)
    }
    return $full
}
function Digest([string]$file){
    $hash=[Security.Cryptography.SHA256]::Create()
    try{$stream=[IO.File]::Open($file,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read);try{return [BitConverter]::ToString($hash.ComputeHash($stream)).Replace('-','').ToLowerInvariant()}finally{$stream.Dispose()}}finally{$hash.Dispose()}
}
function PrivateFile([string]$file,[long]$max){
    $item=Get-Item -LiteralPath $file -Force
    if($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $item.Length -gt $max){throw 'Expected bounded ordinary installed metadata.'}
    $acl=[IO.File]::GetAccessControl($file)
    $rules=@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
    if($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -cne $id.User.Value -or -not $acl.AreAccessRulesProtected -or $rules.Count -ne 1 -or $rules[0].IdentityReference.Value -cne $id.User.Value -or $rules[0].AccessControlType -ne 'Allow' -or $rules[0].IsInherited -or [int]$rules[0].FileSystemRights -ne 0x13019f){throw 'Installed metadata is not protected for the exact current ordinary account.'}
}
function ReadLaunch([string]$path){
    PrivateFile $path 2MB
    $stream=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try{
        if($stream.Length -gt 2MB){throw 'Installed receipt exceeds bound.'}
        $reader=[IO.StreamReader]::new($stream,[Text.UTF8Encoding]::new($false,$true),$false)
        try{return ($reader.ReadToEnd()|ConvertFrom-Json -ErrorAction Stop)}finally{$reader.Dispose()}
    }finally{$stream.Dispose()}
}
# The known Windows profile comes from the actual token, not inherited env.
$cwd=FixedPath ([Environment]::GetFolderPath('UserProfile'))
$local=FixedPath ([Environment]::GetFolderPath('LocalApplicationData'))
if(-not(Test-Path -LiteralPath $cwd -PathType Container) -or -not(Test-Path -LiteralPath $local -PathType Container) -or -not $local.StartsWith($cwd+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'Known local application data is unavailable for this ordinary account.'}
$prefix=FixedPath (Join-Path $local 'ai-commander')
$name=[Environment]::MachineName
if([string]::IsNullOrWhiteSpace($name) -or $name.Length -gt 64 -or $name -match '[\x00-\x1f\x7f]'){throw 'Invalid local device name.'}
function AssertLocalV3([string]$path,[string]$ExpectedName){
    $config=ReadLaunch $path
    $grant=$config.os_user_grant
    $canonicalCwd='\\?\'+$cwd
    if($config.version -ne 3 -or $config.sha256 -cne $approved.AgentSha -or $config.root -ine $canonicalCwd -or $config.relay -cne ($approved.Relay+'/') -or ($ExpectedName -and $config.name -cne $ExpectedName) -or [string]::IsNullOrWhiteSpace($config.name) -or $config.allow_write -isnot [bool] -or $config.allow_write -ne $false -or $config.commands -isnot [Array] -or @($config.commands).Count -ne 0 -or ($config.PSObject.Properties['review_commands'] -and @($config.review_commands).Count -ne 0) -or ($config.PSObject.Properties['additional_roots'] -and @($config.additional_roots).Count -ne 0) -or $config.allow_remote_https -ne $true -or $null -eq $grant -or @($grant.PSObject.Properties).Count -ne 5 -or $grant.access_mode -cne 'os-user' -or $grant.consent_version -ne 1 -or $grant.consent_subject -cne ('sid:'+$id.User.Value) -or $grant.cwd -ine $canonicalCwd -or $grant.relay_origin -cne $approved.Relay){throw 'Native dormant receipt differs from exact local consent; nothing changed.'}
    return $config
}
if(Test-Path -LiteralPath $prefix){
    $installed=Join-Path $prefix 'agent.exe';$launch=Join-Path $prefix 'launch.json'
    if(-not(Test-Path -LiteralPath $installed -PathType Leaf) -or (Digest $installed) -cne $approved.AgentSha){throw 'Existing installation retained unchanged. This candidate has no verified upgrade/migration path for the existing artifact. Use the separately verified scoped update path.'}
    $null=AssertLocalV3 $launch ''
    Write-Host "AI Commander $($approved.Version) exact OS-user image and local receipt already installed. Nothing changed. Existing pairing/runtime/startup state was not revalidated or started."
    return
}
Write-Host "AI Commander $($approved.Version) - Windows x64 (explicit foreground lifecycle candidate)"
Write-Host "Account: $($id.Name)"
Write-Host "Device: $name"
Write-Host "Installation: $prefix"
Write-Host 'This setup requests full file and terminal authority of this current Windows account, subject to its actual OS permissions and ChatGPT action authorization; not Administrator or SYSTEM. No individual directory or command lists.'
Write-Host 'Explicit foreground mode only. Startup registration is disabled until the native stopped boot and reconnect contracts are verified. ChatGPT action authorization remains separate.'
if((Read-Host 'Type INSTALL to authorize this local scope and foreground session') -cne 'INSTALL'){throw 'Cancelled; nothing installed.'}
$stage=Join-Path $local ('aic-os-user-download-'+[Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $stage -ErrorAction Stop|Out-Null
try{
    $zip=Join-Path $stage 'package.zip'
    Invoke-WebRequest -Uri $approved.PackageUrl -UseBasicParsing -OutFile $zip -TimeoutSec 120 -MaximumRedirection 5
    if((Get-Item -LiteralPath $zip).Length -ne $approved.ArchiveLength -or (Digest $zip) -cne $approved.ArchiveSha){throw 'Approved package checksum mismatch; nothing installed.'}
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $expected=@('agent.exe','windows-boot-task.ps1','windows-device-install.md','LICENSE','PREVIEW-NOTES.md','BUILD-INFO.txt','SHA256SUMS')
    $archive=[IO.Compression.ZipFile]::OpenRead($zip)
    try{
        if($archive.Entries.Count -ne $expected.Count){throw 'Unexpected approved package entry count.'}
        $seen=@{}
        foreach($entry in $archive.Entries){
            $leaf=$entry.FullName
            if($leaf -cnotin $expected -or $seen.ContainsKey($leaf) -or $entry.Length -lt 1 -or $entry.Length -gt 512MB -or $entry.Name -cne $leaf -or (($entry.ExternalAttributes -shr 16) -band 0xf000) -in @(0x4000,0xa000)){throw 'Unexpected unsafe package member.'}
            $seen[$leaf]=$true
            $out=Join-Path $stage $leaf
            [IO.Compression.ZipFileExtensions]::ExtractToFile($entry,$out,$false)
        }
    }finally{$archive.Dispose()}
    $hashes=@{}
    foreach($line in [IO.File]::ReadAllLines((Join-Path $stage 'SHA256SUMS'))){
        if($line -cnotmatch '^([a-f0-9]{64}) \*([A-Za-z0-9._-]+)$'){throw 'Unexpected inner checksum syntax.'}
        $digest=$Matches[1];$leaf=$Matches[2]
        if($leaf -cnotin $expected -or $leaf -ceq 'SHA256SUMS' -or $hashes.ContainsKey($leaf) -or (Digest (Join-Path $stage $leaf)) -cne $digest){throw 'Approved package member checksum mismatch.'}
        $hashes[$leaf]=$digest
    }
    if($hashes.Count -ne 6 -or $hashes['agent.exe'] -cne $approved.AgentSha -or (Get-Item -LiteralPath (Join-Path $stage 'agent.exe')).Length -ne $approved.AgentLength){throw 'Approved native image pin mismatch.'}
    $info=[IO.File]::ReadAllLines((Join-Path $stage 'BUILD-INFO.txt'))
    if(('source_commit='+$approved.Source) -cnotin $info -or 'windows_unattended_reboot_verified=false' -cnotin $info){throw 'Unexpected approved build information.'}
    $null=FixedPath $prefix
    if(Test-Path -LiteralPath $prefix){throw 'Installation appeared during download; no overwrite.'}
    $artifact=Join-Path $stage 'agent.exe'
    & $artifact install --prefix $prefix --sha256 $approved.AgentSha --relay $approved.Relay --root $cwd --name $name --access-mode os-user --confirm-os-user-access --allow-remote-https
    if($LASTEXITCODE -ne 0){throw 'Native dormant installation refused.'}
    $installed=Join-Path $prefix 'agent.exe';$launch=Join-Path $prefix 'launch.json'
    if((Digest $installed) -cne $approved.AgentSha){throw 'Installed native image differs; no pairing attempted.'}
    $config=AssertLocalV3 $launch $name
    $receiptHash=Digest $launch
    if(Test-Path -LiteralPath (Join-Path $prefix 'state')){throw 'Unexpected active credential/state after dormant installation; no pairing attempted.'}
}finally{
    Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction Stop
}
# Real owner browser pairing is a distinct trusted-relay action, not shell
# authorization. The native one-shot verifier establishes a dormant grant
# only, not a live WSS session, online device or boot eligibility.
& $installed remote --pair-os-user --prefix $prefix
if($LASTEXITCODE -ne 0){throw 'Dormant pairing not completed. Verified installation retained; no startup.'}
PrivateFile (Join-Path $prefix 'os-user-pair.json') 2MB
if((Digest $launch) -cne $receiptHash -or (Digest $installed) -cne $approved.AgentSha){throw 'Dormant receipt changed after pairing; verification stopped.'}
$verified=@(& $installed remote --verify-os-user --prefix $prefix)
$exitCode=$LASTEXITCODE
$verified|Write-Output
if($exitCode -ne 0 -or $verified -cnotcontains 'Dormant grant verified. Device remains inactive; no tool access was enabled.'){throw 'Dormant verification did not establish the exact inactive state. No boot task attempted.'}
if((Digest $launch) -cne $receiptHash -or (Digest $installed) -cne $approved.AgentSha -or (Test-Path -LiteralPath (Join-Path $prefix 'state'))){throw 'Unexpected post-verification state; no startup attempted.'}
Write-Host 'Dormant grant verified. Starting only this explicitly selected ordinary-account foreground session; no task registration or elevation.'
$readyMarker='Verified native OS-user runtime ready (foreground session).'
$ready=$false
& $installed remote --run-os-user --prefix $prefix | ForEach-Object {
    if($_ -ceq $readyMarker){$ready=$true}
    Write-Output $_
}
$runExit=$LASTEXITCODE
if($runExit -ne 0 -or -not $ready){throw 'Actual foreground readiness was not established or the session failed. The verified installation and pairing are retained; no boot task was registered.'}
Write-Host 'The actual verified foreground session ended. No background task has been registered.'
