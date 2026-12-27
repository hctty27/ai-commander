# Future explicit existing-v0.2.0 interactive startup repair candidate.
# Not served by the current stable route. No elevation, no account-right changes.
# The same native receipt, pairing and executable remain; startup is at sign-in.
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
if(ExistingTask){throw 'An exact startup task already exists. Nothing was changed; do not create another task.'}
Write-Host 'Existing pairing and configuration will be retained. This repair starts the device after this same account signs in to Windows, not before sign-in.'
Write-Host 'No administrator/SYSTEM agent, password, UAC elevation or account-rights grant. Close any running AI Commander console with Ctrl+C before proceeding.'
if((Read-Host 'Type REPAIR to approve this sign-in startup task') -cne 'REPAIR'){throw 'Cancelled; no startup task was created.'}
$probe=@(& $installed remote --probe-os-user-ready --prefix $prefix)
$exit=$LASTEXITCODE;$probe|Write-Output
if($exit -ne 0 -or @($probe|Where-Object {$_ -ceq 'Verified native OS-user readiness probe completed and stopped.'}).Count -ne 1){throw 'Native readiness-and-stop was not verified. Close any active session and retry; nothing was registered.'}
$null=FixedPath $prefix
$null=AssertLocalV3 $launch ''
PrivateFile $pairPath 2MB
if((Digest $installed) -cne $approved.AgentSha -or (Digest $launch) -cne $launchHash -or (Digest $pairPath) -cne $pairHash){throw 'Existing verified installation or pairing changed; no startup task attempted.'}
if(ExistingTask){throw 'An exact startup task appeared. Nothing was changed.'}
function ResolveSid([string]$account){
    if($account.StartsWith('S-1-')){return ([Security.Principal.SecurityIdentifier]::new($account)).Value}
    if($account.StartsWith('.\')){$account=$env:COMPUTERNAME+$account.Substring(1)}
    return ([Security.Principal.NTAccount]::new($account)).Translate([Security.Principal.SecurityIdentifier]).Value
}
function ConfirmExact($task){
    $d=$task.Definition
    if((ResolveSid $d.Principal.UserId) -cne $sid -or $d.Principal.LogonType -ne 3 -or $d.Principal.RunLevel -ne 0 -or $d.Triggers.Count -ne 1 -or $d.Triggers.Item(1).Type -ne 9 -or (ResolveSid $d.Triggers.Item(1).UserId) -cne $sid -or -not $d.Triggers.Item(1).Enabled -or $d.Actions.Count -ne 1 -or $d.Actions.Item(1).Path -cne $canonicalImage -or $d.Actions.Item(1).Arguments -cne $arguments -or $d.Actions.Item(1).WorkingDirectory -cne $canonicalPrefix -or $d.Settings.RestartCount -ne 0 -or $d.Settings.MultipleInstances -ne 2 -or -not $d.Settings.Enabled -or -not $d.Settings.AllowDemandStart){throw 'Unexpected sign-in task definition; no task was adopted or force-stopped.'}
    $acl=[Security.AccessControl.RawSecurityDescriptor]::new($task.GetSecurityDescriptor(5))
    if(!$acl.Owner -or $acl.Owner.Value -cne $sid -or $acl.DiscretionaryAcl.Count -ne 3 -or -not ($acl.ControlFlags -band [Security.AccessControl.ControlFlags]::DiscretionaryAclProtected)){throw 'Unexpected same-account task ACL shape'}
    $remaining=@{'S-1-5-18'=0x001F01FF;'S-1-5-32-544'=0x001F01FF}
    $remaining[$sid]=0x001F01FF
    foreach($ace in $acl.DiscretionaryAcl){
        $who=$ace.SecurityIdentifier.Value
        if(!$remaining.ContainsKey($who) -or $ace.AceType -ne [Security.AccessControl.AceType]::AccessAllowed -or $ace.AceFlags -ne [Security.AccessControl.AceFlags]::None -or ([int64]$ace.AccessMask -band 0xffffffffL) -ne $remaining[$who]){throw 'Unexpected same-account task ACL grant'}
        $remaining.Remove($who)
    }
    if($remaining.Count){throw 'Missing exact task ACL grant'}
}
$d=$svc.NewTask(0)
$d.RegistrationInfo.Description='AI Commander OS-user sign-in startup, same ordinary account; native resume'
$d.Principal.UserId=$sid;$d.Principal.LogonType=3;$d.Principal.RunLevel=0
$d.Settings.Enabled=$true;$d.Settings.AllowDemandStart=$true;$d.Settings.ExecutionTimeLimit='PT0S'
$d.Settings.MultipleInstances=2;$d.Settings.DisallowStartIfOnBatteries=$false;$d.Settings.StopIfGoingOnBatteries=$false
$d.Settings.StartWhenAvailable=$false
$trigger=$d.Triggers.Create(9);$trigger.UserId=$sid;$trigger.Enabled=$true
$exec=$d.Actions.Create(0);$exec.Path=$canonicalImage;$exec.Arguments=$arguments;$exec.WorkingDirectory=$canonicalPrefix
$sddl="O:${sid}D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;${sid})"
$registered=$null
try{
    # CREATE only, never replace; the task's ordinary owner retains its
    # normal control. InteractiveToken/LeastPrivilege has no password.
    $registered=$folder.RegisterTaskDefinition($name,$d,18,$id.Name,$null,3,$sddl)
    ConfirmExact $registered
    $scheduler=[IO.Path]::Combine([Environment]::GetFolderPath('System'),'schtasks.exe')
    & $scheduler /Run /TN ('\'+$name)
    if($LASTEXITCODE -ne 0){throw "Exact task demand-start rejected (exit $LASTEXITCODE)."}
    $deadline=[DateTime]::UtcNow.AddSeconds(20)
    do{Start-Sleep -Milliseconds 200;$registered=$folder.GetTask($name);if($registered.State -eq 4){break}}while([DateTime]::UtcNow -lt $deadline)
    ConfirmExact $registered
    if($registered.State -ne 4){throw "Exact task did not remain running (state $($registered.State), last result $($registered.LastTaskResult))."}
    Write-Host "Exact same-account least-privilege sign-in task is running: $name. Confirm online in dashboard. No unattended pre-sign-in startup was enabled."
}catch{
    # Do not stop anything active, and never delete an unknown definition.
    if($registered){
        try{
            $current=$folder.GetTask($name);ConfirmExact $current
            if($current.State -in @(2,4)){Write-Warning 'New exact task queued/running; inspect it. No force-stop or removal.'}
            else{$folder.DeleteTask($name,0);Write-Warning 'Exact newly registered stopped task removed; pairing retained.'}
        }catch{Write-Warning 'Task rollback could not verify the exact stopped task. No force-stop attempted.'}
    }
    throw
}
