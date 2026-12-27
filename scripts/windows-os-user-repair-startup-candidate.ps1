# Future explicit existing-v0.2.0 current-user Startup folder repair.
# No task registration, UAC, password, or account-right changes.
# Starts after interactive Windows sign-in only; never claim pre-sign-in boot.
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
$approved = @{
    Version='v0.2.0'
    Source='179445ec4c9b3bb958b9bde9dd00a4b1e4a14705'
    PackageUrl='https://github.com/hctty27/ai-commander/releases/download/v0.2.0/ai-commander-v0.2.0-windows-x64-agent.zip'
    ArchiveLength=4432722
    ArchiveSha='0e5696950d63a7b61e87ff33d0fadd7ca5353c2f93231dde89dd8f240aa84842'
    AgentLength=10805760
    AgentSha='0660218a32f72a7db08bac8310797d0cf19bb41c3b734fa6ee3d993c6389d01d'
    OsUserBootHelperSha='3fd1f4e3bf36e2baf3fb8e89649c97ed2b9e605bdc455ce3ae0b94a50884904d'
    Relay='https://ai-commander.hcsi.cc'
    DormantOsUser=$true
    ActiveForeground=$true
    BootLifecycle=$true
}
$id=[Security.Principal.WindowsIdentity]::GetCurrent()
$principal=[Security.Principal.WindowsPrincipal]::new($id)
if($env:OS -ne 'Windows_NT' -or $env:PROCESSOR_ARCHITECTURE -ne 'AMD64' -or -not [Environment]::Is64BitProcess -or $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -or $id.User.Value -in @('S-1-5-18','S-1-5-19','S-1-5-20')){throw 'Run in a normal, non-elevated Windows PowerShell under the already paired account.'}
# The native readiness operation independently checks the effective token:
# no elevation, no enabled administrators group, no high integrity.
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
function AssertLocalV3([string]$path,[string]$ExpectedName){
    $config=ReadLaunch $path
    $grant=$config.os_user_grant
    $canonicalCwd='\\?\'+$cwd
    if($config.version -ne 3 -or $config.sha256 -cne $approved.AgentSha -or $config.root -ine $canonicalCwd -or $config.relay -cne ($approved.Relay+'/') -or ($ExpectedName -and $config.name -cne $ExpectedName) -or [string]::IsNullOrWhiteSpace($config.name) -or $config.allow_write -isnot [bool] -or $config.allow_write -ne $false -or $config.commands -isnot [Array] -or @($config.commands).Count -ne 0 -or ($config.PSObject.Properties['review_commands'] -and @($config.review_commands).Count -ne 0) -or ($config.PSObject.Properties['additional_roots'] -and @($config.additional_roots).Count -ne 0) -or $config.allow_remote_https -ne $true -or $null -eq $grant -or @($grant.PSObject.Properties).Count -ne 5 -or $grant.access_mode -cne 'os-user' -or $grant.consent_version -ne 1 -or $grant.consent_subject -cne ('sid:'+$id.User.Value) -or $grant.cwd -ine $canonicalCwd -or $grant.relay_origin -cne $approved.Relay){throw 'Native dormant receipt differs from exact local consent; nothing changed.'}
    return $config
}
$installed=Join-Path $prefix 'agent.exe'
$launch=Join-Path $prefix 'launch.json'
$pairPath=Join-Path $prefix 'os-user-pair.json'
if(-not(Test-Path -LiteralPath $prefix -PathType Container)){throw 'An existing paired v0.2.0 installation is required; nothing changed.'}
$item=Get-Item -LiteralPath $installed -Force
if($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $item.Length -ne $approved.AgentLength -or (Digest $installed) -cne $approved.AgentSha){throw 'Existing executable does not match the approved v0.2.0 artifact; nothing changed.'}
$null=AssertLocalV3 $launch ''
PrivateFile $pairPath 2MB
$launchHash=Digest $launch
$pairHash=Digest $pairPath
$canonicalPrefix='\\?\'+$prefix
$canonicalImage=$canonicalPrefix+'\agent.exe'
$arguments='remote --resume-os-user --prefix "'+$canonicalPrefix+'"'
$sid=$id.User.Value
$sha=[Security.Cryptography.SHA256]::Create()
try{$taskId=[BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($sid+'|'+$canonicalPrefix))).Replace('-','').Substring(0,24)}finally{$sha.Dispose()}
# Same identity namespace as the previous boot helper prevents duplicate
# boot and sign-in tasks, even under a competing registration attempt.
$name='AI-Commander-Boot-'+$taskId
$svc=New-Object -ComObject Schedule.Service;$svc.Connect();$folder=$svc.GetFolder('\')
function ExistingTask {
    try{return $folder.GetTask($name)}catch{if($_.Exception.HResult -ne -2147024894){throw};return $null}
}
if(ExistingTask){throw 'An exact startup task already exists. No competing shortcut was created.'}
$startup=FixedPath ([Environment]::GetFolderPath('Startup'))
if(-not(Test-Path -LiteralPath $startup -PathType Container) -or -not $startup.StartsWith($cwd+'\',[StringComparison]::OrdinalIgnoreCase) -or $startup.Substring(0,2) -ine $local.Substring(0,2)){throw 'Known current-user Startup directory must exist on the same fixed local volume.'}
$shortcutPath=Join-Path $startup ('AI-Commander-Startup-'+$taskId+'.lnk')
if(Test-Path -LiteralPath $shortcutPath){throw 'Exact Startup shortcut already exists. No duplicate was created.'}
Write-Host 'Existing pairing/configuration are retained. This creates a current-user Startup shortcut, which starts after Windows sign-in, not before.'
Write-Host 'No administrator/SYSTEM agent, password, UAC elevation or account-rights grant. Close any running AI Commander console with Ctrl+C before proceeding.'
if((Read-Host 'Type REPAIR to approve this current-user Startup shortcut') -cne 'REPAIR'){throw 'Cancelled; no startup shortcut was created.'}
$probe=@(& $installed remote --probe-os-user-ready --prefix $prefix)
$exit=$LASTEXITCODE;$probe|Write-Output
if($exit -ne 0 -or @($probe|Where-Object {$_ -ceq 'Verified native OS-user readiness probe completed and stopped.'}).Count -ne 1){throw 'Native readiness-and-stop was not verified. Close any active session and retry; nothing was registered.'}
$null=FixedPath $prefix
$null=AssertLocalV3 $launch ''
PrivateFile $pairPath 2MB
if((Digest $installed) -cne $approved.AgentSha -or (Digest $launch) -cne $launchHash -or (Digest $pairPath) -cne $pairHash){throw 'Existing verified installation or pairing changed; no startup task attempted.'}
if((ExistingTask) -or (Test-Path -LiteralPath $shortcutPath)){throw 'An exact startup task/shortcut appeared. Nothing was changed.'}
# Save the exact .lnk outside Startup first; use same-volume no-overwrite
# publication, so no partially written shortcut can run at sign-in.
$stage=Join-Path $local ('AI-Commander-Startup-Stage-'+[Guid]::NewGuid().ToString('N'))
$stageCreated=$false;$published=$false;$linkHash=$null
$wsh=New-Object -ComObject WScript.Shell
$linkArguments='remote --resume-os-user --prefix "'+$prefix+'"'
function ConfirmShortcut([string]$path){
    $item=Get-Item -LiteralPath $path -Force
    if($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $item.Length -le 0 -or $item.Length -gt 65536){throw 'Unexpected bounded Startup shortcut'}
    $owner=[IO.File]::GetAccessControl($path).GetOwner([Security.Principal.SecurityIdentifier]).Value
    if($owner -cne $sid){throw 'Startup shortcut owner differs from the ordinary paired account'}
    $link=$wsh.CreateShortcut($path)
    if($link.TargetPath -ine $installed -or $link.Arguments -cne $linkArguments -or $link.WorkingDirectory -ine $prefix -or $link.WindowStyle -ne 7 -or $link.Description -cne 'AI Commander same-account sign-in startup'){throw 'Startup shortcut differs from the exact native resume action'}
}
try{
    if(Test-Path -LiteralPath $stage){throw 'Unexpected local staging collision'}
    [IO.Directory]::CreateDirectory($stage)|Out-Null;$stageCreated=$true
    $null=FixedPath $stage
    $temp=Join-Path $stage 'startup.lnk'
    $link=$wsh.CreateShortcut($temp)
    $link.TargetPath=$installed;$link.Arguments=$linkArguments;$link.WorkingDirectory=$prefix
    $link.WindowStyle=7;$link.Description='AI Commander same-account sign-in startup'
    $link.Save()
    ConfirmShortcut $temp;$linkHash=Digest $temp
    if((ExistingTask) -or (Test-Path -LiteralPath $shortcutPath)){throw 'Exact startup appeared; no competing shortcut published'}
    $null=FixedPath $startup
    [IO.File]::Move($temp,$shortcutPath);$published=$true
    ConfirmShortcut $shortcutPath
    if((Digest $shortcutPath) -cne $linkHash){throw 'Shortcut bytes changed during publication'}
    if(ExistingTask){throw 'An exact scheduled startup task appeared; refuse duplicate configuration'}
} catch {
    # Roll back only the newly published exact bytes/owner/action, never a
    # previously existing or changed shortcut. No process is force-stopped.
    if($published){
        try{ConfirmShortcut $shortcutPath;if((Digest $shortcutPath) -cne $linkHash){throw 'Shortcut changed'};[IO.File]::Delete($shortcutPath)}
        catch{Write-Warning 'Could not verify the exact newly created shortcut for removal. Inspect it; no broader cleanup.'}
    }
    throw
} finally {
    if($stageCreated){
        # Exact random stage, bounded known file only; never recursive cleanup.
        $temp=Join-Path $stage 'startup.lnk'
        if(Test-Path -LiteralPath $temp){[IO.File]::Delete($temp)}
        [IO.Directory]::Delete($stage,$false)
    }
}
Write-Host "Exact current-user Startup shortcut created: $shortcutPath"
Write-Host 'Starts only when this same user signs in. No pre-sign-in startup or elevated agent.'
# Launch the exact published shortcut using the current ordinary account.
# Native token/receipt and exclusive state guards remain authoritative.
try{
    ConfirmShortcut $shortcutPath
    if((Digest $shortcutPath) -cne $linkHash){throw 'Shortcut changed before launch'}
    Start-Process -FilePath $shortcutPath -ErrorAction Stop
    Write-Host 'Startup shortcut launch requested. Confirm the device online in the authenticated dashboard; actual sign-in restart remains unverified.'
}catch{throw ('The exact sign-in shortcut is retained; immediate launch was not confirmed. Nothing was re-paired. '+$_.Exception.Message)}
