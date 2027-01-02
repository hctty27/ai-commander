# Version-specific local uninstaller. Render only with signed platform component pins.
& {
[CmdletBinding()]
param([ValidateSet('zh','en')][string]$Locale)
$ErrorActionPreference='Stop'
$script:chosenLocale=if($Locale){$Locale}elseif([Globalization.CultureInfo]::CurrentUICulture.TwoLetterISOLanguageName -ceq 'zh'){'zh'}else{'en'}
function L([string]$en,[string]$zh){if($script:chosenLocale -ceq 'zh'){return $zh};return $en}
function Say([string]$en,[string]$zh){Write-Host (L $en $zh)}
$approved=@{
  Version='@AIC_VERSION@'
  AgentSha='@AIC_AGENT_SHA256@'
  AgentLength='@AIC_AGENT_SIZE@'
  TraySha='@AIC_TRAY_SHA256@'
  TrayLength='@AIC_TRAY_SIZE@'
  Relay='@AIC_RELEASE_ORIGIN@'
}
if($approved.Version -cnotmatch '^v[0-9]+\.[0-9]+\.[0-9]+$' -or $approved.AgentSha -cnotmatch '^[a-f0-9]{64}$' -or $approved.TraySha -cnotmatch '^[a-f0-9]{64}$' -or $approved.AgentLength -cnotmatch '^[0-9]+$' -or $approved.TrayLength -cnotmatch '^[0-9]+$'){throw 'Unrendered or invalid exact-version signed image pins.'}
$approved.AgentLength=[long]$approved.AgentLength;$approved.TrayLength=[long]$approved.TrayLength
if($approved.AgentLength -le 0 -or $approved.AgentLength -gt 512MB -or $approved.TrayLength -le 0 -or $approved.TrayLength -gt 64MB){throw 'Invalid signed image sizes.'}
$relayUri=[Uri]$approved.Relay
if(-not $relayUri.IsAbsoluteUri -or $relayUri.Scheme -cne 'https' -or $relayUri.UserInfo -or $relayUri.Query -or $relayUri.Fragment -or $relayUri.AbsolutePath -cne '/' -or $approved.Relay -cne $relayUri.GetLeftPart([UriPartial]::Authority)){throw 'Invalid exact approved HTTPS relay origin.'}
if($env:OS -ne 'Windows_NT' -or $env:PROCESSOR_ARCHITECTURE -ne 'AMD64' -or -not [Environment]::Is64BitProcess){throw 'Use native x64 Windows PowerShell under the intended ordinary account.'}
$id=[Security.Principal.WindowsIdentity]::GetCurrent()
$principal=[Security.Principal.WindowsPrincipal]::new($id)
if($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -or $id.User.Value -in @('S-1-5-18','S-1-5-19','S-1-5-20')){throw 'Use the intended ordinary non-administrator Windows account. No elevation is needed.'}
# Filtered admin-member is not an active administrator. Query actual
# non-elevated token; never infer authority from account membership alone.
if(-not ('AicInstallerTokenFacts' -as [type])){
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class AicInstallerTokenFacts {
 [DllImport("advapi32.dll",SetLastError=true)] static extern bool GetTokenInformation(IntPtr token,int cls,out int value,int size,out int used);
 public static int Int32Info(IntPtr token,int cls){int v,n;if(!GetTokenInformation(token,cls,out v,4,out n))throw new System.ComponentModel.Win32Exception();return v;}
}
'@
}
$tokenElevationType=[AicInstallerTokenFacts]::Int32Info($id.Token,18)
if([AicInstallerTokenFacts]::Int32Info($id.Token,20) -ne 0 -or $tokenElevationType -eq 2){throw 'Use the ordinary non-elevated token, not Run as administrator.'}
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
function AssertLocalV3([string]$path,[string]$ExpectedName,[string]$ExpectedHash=$approved.AgentSha){
    $config=ReadLaunch $path
    $grant=$config.os_user_grant
    $canonicalCwd='\\?\'+$cwd
    if($config.version -ne 3 -or $config.sha256 -cne $ExpectedHash -or $config.root -ine $canonicalCwd -or $config.relay -cne ($approved.Relay+'/') -or ($ExpectedName -and $config.name -cne $ExpectedName) -or [string]::IsNullOrWhiteSpace($config.name) -or $config.allow_write -isnot [bool] -or $config.allow_write -ne $false -or $config.commands -isnot [Array] -or @($config.commands).Count -ne 0 -or ($config.PSObject.Properties['review_commands'] -and @($config.review_commands).Count -ne 0) -or ($config.PSObject.Properties['additional_roots'] -and @($config.additional_roots).Count -ne 0) -or $config.allow_remote_https -ne $true -or $null -eq $grant -or @($grant.PSObject.Properties).Count -ne 5 -or $grant.access_mode -cne 'os-user' -or $grant.consent_version -ne 1 -or $grant.consent_subject -cne ('sid:'+$id.User.Value) -or $grant.cwd -ine $canonicalCwd -or $grant.relay_origin -cne $approved.Relay){throw 'Native dormant receipt differs from exact local consent; nothing changed.'}
    return $config
}
$installed=Join-Path $prefix 'agent.exe';$launch=Join-Path $prefix 'launch.json'
$pairPath=Join-Path $prefix 'os-user-pair.json';$trayExe=Join-Path $prefix 'agent-tray.exe'
$canonicalPrefix='\\?\'+$prefix;$canonicalImage=$canonicalPrefix+'\agent.exe'
$expectedArgs='remote --resume-os-user --prefix "'+$canonicalPrefix+'"'
$oldLinkArgs='remote --resume-os-user --prefix "'+$prefix+'"'
$trayArgs='--prefix "'+$prefix+'"'
$sid=$id.User.Value
function TextDigest([string]$text){
 $sha=[Security.Cryptography.SHA256]::Create()
 try{return [BitConverter]::ToString($sha.ComputeHash([Text.UTF8Encoding]::new($false,$true).GetBytes($text))).Replace('-','').ToLowerInvariant()}
 finally{$sha.Dispose()}
}
$taskId=(TextDigest ($sid+'|'+$canonicalPrefix)).Substring(0,24).ToUpperInvariant()
$taskName='AI-Commander-Boot-'+$taskId
$shortcutLeaf='AI-Commander-Startup-'+$taskId+'.lnk'
$backupPath=Join-Path $local ('AI-Commander-Startup-Backup-'+$taskId+'.lnk')
$svc=$null;$folder=$null;$wsh=$null;$startup=$null;$shortcutPath=$null
function InitStartup {
 $script:svc=New-Object -ComObject Schedule.Service;$script:svc.Connect();$script:folder=$script:svc.GetFolder('\')
 $script:wsh=New-Object -ComObject WScript.Shell
 $known=[Environment]::GetFolderPath('Startup')
 if($known){
   $script:startup=FixedPath $known
   if(-not(Test-Path -LiteralPath $script:startup -PathType Container) -or -not $script:startup.StartsWith($cwd+'\',[StringComparison]::OrdinalIgnoreCase) -or $script:startup.Substring(0,2) -ine $local.Substring(0,2)){throw 'Known current-user Startup folder is not on the expected fixed local volume.'}
   $script:shortcutPath=Join-Path $script:startup $shortcutLeaf
 }
}
function ExistingTask {
 try{return $script:folder.GetTask($taskName)}catch{if($_.Exception.HResult -ne -2147024894){throw};return $null}
}
function ResolveSid([string]$value){
 if($value.StartsWith('S-1-')){return ([Security.Principal.SecurityIdentifier]::new($value)).Value}
 if($value.StartsWith('.\')){$value=$env:COMPUTERNAME+$value.Substring(1)}
 return ([Security.Principal.NTAccount]::new($value)).Translate([Security.Principal.SecurityIdentifier]).Value
}
function ConfirmBootTask($task){
 $d=$task.Definition
 if((ResolveSid $d.Principal.UserId) -cne $sid -or $d.Principal.LogonType -ne 1 -or $d.Principal.RunLevel -ne 0 -or $d.Triggers.Count -ne 1 -or $d.Triggers.Item(1).Type -ne 8 -or -not $d.Triggers.Item(1).Enabled -or $d.Actions.Count -ne 1 -or $d.Actions.Item(1).Path -cne $canonicalImage -or $d.Actions.Item(1).Arguments -cne $expectedArgs -or $d.Actions.Item(1).WorkingDirectory -cne $canonicalPrefix -or $d.Settings.RestartCount -ne 0 -or $d.Settings.MultipleInstances -ne 2 -or -not $d.Settings.Enabled -or -not $d.Settings.AllowDemandStart){throw 'Existing startup task is not the exact verified prior boot definition; no change.'}
 $acl=[Security.AccessControl.RawSecurityDescriptor]::new($task.GetSecurityDescriptor(5))
 $remaining=@{'S-1-5-18'=0x001F01FF;'S-1-5-32-544'=0x001F01FF};$remaining[$sid]=0x001200A9
 if(!$acl.Owner -or $acl.Owner.Value -cne 'S-1-5-32-544' -or $acl.DiscretionaryAcl.Count -ne 3 -or -not ($acl.ControlFlags -band [Security.AccessControl.ControlFlags]::DiscretionaryAclProtected)){throw 'Existing boot task ACL shape changed.'}
 foreach($ace in $acl.DiscretionaryAcl){
   $who=$ace.SecurityIdentifier.Value
   if(!$remaining.ContainsKey($who) -or $ace.AceType -ne [Security.AccessControl.AceType]::AccessAllowed -or $ace.AceFlags -ne [Security.AccessControl.AceFlags]::None -or ([int64]$ace.AccessMask -band 0xffffffffL) -ne $remaining[$who]){throw 'Existing boot task ACL changed.'}
   $remaining.Remove($who)
 }
 if($remaining.Count){throw 'Missing prior boot task grant.'}
}
function ConfirmLink([string]$path,[string]$mode){
 $item=Get-Item -LiteralPath $path -Force
 if($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $item.Length -le 0 -or $item.Length -gt 65536 -or [IO.File]::GetAccessControl($path).GetOwner([Security.Principal.SecurityIdentifier]).Value -cne $sid){throw 'Startup shortcut is not the bounded ordinary owner file.'}
 $link=$script:wsh.CreateShortcut($path)
 if($mode -ceq 'old'){
   if($link.TargetPath -ine $installed -or $link.Arguments -cne $oldLinkArgs -or $link.WorkingDirectory -ine $prefix -or $link.WindowStyle -ne 7 -or $link.Description -cne 'AI Commander same-account sign-in startup'){throw 'Existing shortcut differs from the approved prior direct agent.'}
 }elseif($mode -ceq 'tray'){
   if($link.TargetPath -ine $trayExe -or $link.Arguments -cne $trayArgs -or $link.WorkingDirectory -ine $prefix -or $link.WindowStyle -ne 1 -or $link.Description -cne 'AI Commander visible same-account tray startup'){throw 'Existing shortcut differs from the exact tray action.'}
 }else{throw 'Unknown shortcut mode.'}
}
function ConfirmTrayTask($task){
 $d=$task.Definition
 if((ResolveSid $d.Principal.UserId) -cne $sid -or $d.Principal.LogonType -ne 3 -or $d.Principal.RunLevel -ne 0 -or $d.Triggers.Count -ne 1 -or $d.Triggers.Item(1).Type -ne 9 -or (ResolveSid $d.Triggers.Item(1).UserId) -cne $sid -or $d.Triggers.Item(1).Delay -cne 'PT20S' -or -not $d.Triggers.Item(1).Enabled -or $d.Actions.Count -ne 1 -or $d.Actions.Item(1).Path -cne ($canonicalPrefix+'\agent-tray.exe') -or $d.Actions.Item(1).Arguments -cne $trayArgs -or $d.Actions.Item(1).WorkingDirectory -cne $canonicalPrefix -or $d.Settings.RestartCount -ne 0 -or $d.Settings.MultipleInstances -ne 2 -or -not $d.Settings.Enabled -or -not $d.Settings.AllowDemandStart){throw 'Existing sign-in tray task differs from exact local definition.'}
 $acl=[Security.AccessControl.RawSecurityDescriptor]::new($task.GetSecurityDescriptor(5))
 $remaining=@{'S-1-5-18'=0x001F01FF;'S-1-5-32-544'=0x001F01FF};$remaining[$sid]=0x001F01FF
 if(!$acl.Owner -or $acl.Owner.Value -cne $sid -or $acl.DiscretionaryAcl.Count -ne 3 -or -not ($acl.ControlFlags -band [Security.AccessControl.ControlFlags]::DiscretionaryAclProtected)){throw 'Existing tray task ACL shape changed.'}
 foreach($ace in $acl.DiscretionaryAcl){
   $who=$ace.SecurityIdentifier.Value
   if(!$remaining.ContainsKey($who) -or $ace.AceType -ne [Security.AccessControl.AceType]::AccessAllowed -or $ace.AceFlags -ne [Security.AccessControl.AceFlags]::None -or ([int64]$ace.AccessMask -band 0xffffffffL) -ne $remaining[$who]){throw 'Existing tray task ACL grant changed.'}
   $remaining.Remove($who)
 }
 if($remaining.Count){throw 'Missing exact tray task grant.'}
}
function StartupInventory {
 $task=ExistingTask
 $linkExists=$script:shortcutPath -and (Test-Path -LiteralPath $script:shortcutPath)
 $backupExists=Test-Path -LiteralPath $backupPath
 if($backupExists){ConfirmLink $backupPath 'old'}
 if($task){
   if($linkExists){throw 'Competing startup definitions exist; nothing changed.'}
   if($task.Definition.Principal.LogonType -eq 1){ConfirmBootTask $task;if($backupExists){throw 'Unexpected boot task with shortcut backup.'};return @{Kind='boot';Task=$task}}
   ConfirmTrayTask $task;return @{Kind='tray-task';Task=$task;Backup=$backupExists}
 }
 if($linkExists){
   ConfirmLink $script:shortcutPath 'old'
   if($backupExists){throw 'Ambiguous old startup shortcut and backup; no change.'}
   return @{Kind='old';Backup=$false}
 }
 if($backupExists){return @{Kind='recover-link';Backup=$true}}
 return @{Kind='none';Backup=$false}
}
function VerifyImage([string]$path,[string]$hash,[long]$length){
 $item=Get-Item -LiteralPath $path -Force
 if($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $item.Length -ne $length -or (Digest $path) -cne $hash){throw 'Image does not match exact approved bytes.'}
}
function VerifyTray {
 VerifyImage $trayExe $approved.TraySha $approved.TrayLength
 if([IO.File]::GetAccessControl($trayExe).GetOwner([Security.Principal.SecurityIdentifier]).Value -cne $sid){throw 'Tray executable owner differs from paired ordinary account.'}
}
function ReopenShortcutPath {
 $programs=FixedPath ([Environment]::GetFolderPath('Programs'))
 if(-not(Test-Path -LiteralPath $programs -PathType Container) -or -not $programs.StartsWith($cwd+'\',[StringComparison]::OrdinalIgnoreCase) -or $programs.Substring(0,2) -ine $local.Substring(0,2)){throw 'Known current-user Programs folder is unavailable.'}
 if($programs -ieq $script:startup){throw 'Programs is not a distinct normal Start menu folder.'}
 return Join-Path $programs 'AI Commander.lnk'
}
function ConfirmReopenShortcut([string]$path){
 $item=Get-Item -LiteralPath $path -Force
 if($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $item.Length -le 0 -or $item.Length -gt 65536 -or [IO.File]::GetAccessControl($path).GetOwner([Security.Principal.SecurityIdentifier]).Value -cne $sid){throw 'Start menu shortcut is not a bounded ordinary owner file.'}
 $link=$script:wsh.CreateShortcut($path)
 if($link.TargetPath -ine $trayExe -or $link.Arguments -cne $trayArgs -or $link.WorkingDirectory -ine $prefix -or $link.WindowStyle -ne 1 -or $link.Description -cne 'AI Commander - open visible tray controller'){throw 'Existing Start menu shortcut differs from exact local action; no overwrite.'}
}
function ExactInstalledProcesses {
 return @(Get-CimInstance Win32_Process -Filter "Name='agent.exe' OR Name='agent-tray.exe'" -ErrorAction Stop|Where-Object {$_.ExecutablePath -ieq $installed -or $_.ExecutablePath -ceq $canonicalImage -or $_.ExecutablePath -ieq $trayExe -or $_.ExecutablePath -ceq ($canonicalPrefix+'\agent-tray.exe')})
}
function AssertStoppedProcesses {
 # Read only exact installed paths; native CAS/probe lock independently
 # refuses a race. Never terminate a user's tray or foreground agent.
 $matches=@(ExactInstalledProcesses)
 if($matches.Count){throw 'Close the existing tray via Exit, or the active foreground agent via Ctrl+C, before upgrade/repair. No process was stopped.'}
}
function ReadPairingStatus {
 # Only the verified native status command can authenticate these states.
 # A generic 401/403, transport error or malformed output is unknown.
 try{
   $lines=@(& $installed remote --status-os-user-pair --prefix $prefix)
   $rc=$LASTEXITCODE
   if($rc -ne 0 -or $lines.Count -ne 1){return 'unknown'}
   switch -CaseSensitive ($lines[0]){
     'Verified OS-user pairing status: paired.'{return 'paired'}
     'Verified OS-user pairing status: revoked.'{return 'revoked'}
     'Verified OS-user pairing status: unpaired.'{return 'unpaired'}
     default{return 'unknown'}
   }
 }catch{return 'unknown'}
}
function SnapshotPair {
 if(-not(Test-Path -LiteralPath $pairPath)){return $null}
 PrivateFile $pairPath 2MB
 return Digest $pairPath
}

function Present([string]$path) {
    # Get-Item detects reparse points and nonregular objects even when a
    # target cannot be opened. An inaccessible/unexpected object is not empty.
    try{$null=Get-Item -LiteralPath $path -Force -ErrorAction Stop;return $true}
    catch [System.Management.Automation.ItemNotFoundException]{return $false}
}
function SameOwner([string]$path){
    if([IO.File]::GetAccessControl($path).GetOwner([Security.Principal.SecurityIdentifier]).Value -cne $sid){throw 'Image owner does not match this ordinary account.'}
}
function VerifyInstalled {
    $null=FixedPath $prefix
    if(-not(Test-Path -LiteralPath $prefix -PathType Container)){throw 'No exact installed prefix.'}
    if([IO.Directory]::GetAccessControl($prefix).GetOwner([Security.Principal.SecurityIdentifier]).Value -cne $sid){throw 'Installed prefix owner differs from this account.'}
    if((Present (Join-Path $prefix '.upgrade.json')) -or (Present (Join-Path $prefix '.tray-upgrade.json'))){throw 'Earlier upgrade is incomplete. Recover with the exact signed installer first.'}
    VerifyImage $installed $approved.AgentSha $approved.AgentLength
    SameOwner $installed
    $null=AssertLocalV3 $launch ''
    if(Present $trayExe){VerifyTray}
    if(Present $pairPath){PrivateFile $pairPath 2MB}
}
VerifyInstalled
$version=@(& $installed version);if($LASTEXITCODE -ne 0 -or $version.Count -ne 1 -or $version[0] -cne ('AI Commander '+$approved.Version)){throw 'Installed executable version does not match signed pin.'}
$launchHash=Digest $launch
$trayPresent=Present $trayExe
function VerifySameInstall {
    VerifyInstalled
    if((Digest $launch) -cne $launchHash -or (Present $trayExe) -ne $trayPresent){throw 'Installation changed during uninstallation.'}
}
InitStartup
$inventory=StartupInventory
if($inventory.Kind -ceq 'boot'){
    # This is deliberately not the sign-in task: the existing ACL grants
    # the standard account read/run only. Do not alter its ACL or elevate.
    throw ('Administrator-owned pre-login boot task detected. Have the local administrator review and remove only task '+$taskName+' after stopping idle work; then rerun as the same ordinary account. No pairing or files changed.')
}
$reopen=ReopenShortcutPath
$reopenPresent=Present $reopen
if($reopenPresent){ConfirmReopenShortcut $reopen;$reopenHash=Digest $reopen}else{$reopenHash=$null}
$oldPresent=Present $backupPath
if($oldPresent){ConfirmLink $backupPath 'old';$backupHash=Digest $backupPath}else{$backupHash=$null}
$linkPresent=$script:shortcutPath -and (Present $script:shortcutPath)
if($linkPresent){ConfirmLink $script:shortcutPath 'old';$linkHash=Digest $script:shortcutPath}else{$linkHash=$null}
if($inventory.Kind -ceq 'tray-task' -and !$trayPresent){throw 'Exact sign-in task exists but signed tray is absent. Inspect interrupted setup before uninstalling.'}
function VerifyStartup {
    $now=StartupInventory
    if($now.Kind -cne $inventory.Kind -or [bool]$now.Backup -ne [bool]$inventory.Backup){throw 'Startup changed during uninstallation.'}
    if((Present $reopen) -ne $reopenPresent -or (Present $backupPath) -ne $oldPresent -or [bool]($script:shortcutPath -and (Present $script:shortcutPath)) -ne [bool]$linkPresent){throw 'A startup shortcut changed; no unverified object removed.'}
    if($reopenPresent){ConfirmReopenShortcut $reopen;if((Digest $reopen) -cne $reopenHash){throw 'Start menu shortcut changed.'}}
    if($oldPresent){ConfirmLink $backupPath 'old';if((Digest $backupPath) -cne $backupHash){throw 'Backup shortcut changed.'}}
    if($linkPresent){ConfirmLink $script:shortcutPath 'old';if((Digest $script:shortcutPath) -cne $linkHash){throw 'Startup shortcut changed.'}}
    return $now
}
function StopExactTray {
    $before=VerifyStartup
    $matches=@(ExactInstalledProcesses)
    $taskBusy=$before.Task -and $before.Task.State -in @(2,4)
    if(!$matches.Count -and !$taskBusy){return}
    if(!$trayPresent){throw 'Stop the current local foreground process first. No task or process forced to stop.'}
    $runningTray=@($matches|Where-Object {$_.ExecutablePath -ieq $trayExe -or $_.ExecutablePath -ceq ($canonicalPrefix+'\agent-tray.exe')})
    if($runningTray.Count -ne 1){throw 'No single exact running tray. Exit the existing tray or Ctrl+C in foreground and retry.'}
    VerifyTray
    $session=[Diagnostics.Process]::GetCurrentProcess().SessionId
    foreach($proc in $matches){
        $owner=Invoke-CimMethod -InputObject $proc -MethodName GetOwnerSid -ErrorAction Stop
        if($owner.ReturnValue -ne 0 -or $owner.Sid -cne $sid -or [int]$proc.SessionId -ne $session){throw 'Process is not exact local account/session.'}
    }
    # Native tray owns the local graceful-stop decision and can refuse busy
    # work. The helper is never force terminated and never terminates tasks.
    $request=Start-Process -FilePath $trayExe -ArgumentList @('--request-stop','--prefix',('"'+$prefix+'"'),'--sha256',$approved.TraySha) -WorkingDirectory $prefix -PassThru
    try{
        $null=$request.Handle
        if(!$request.WaitForExit(10000)){throw 'Idle shutdown not confirmed. Exit locally when idle and retry.'}
        $request.WaitForExit()
        if($request.ExitCode -ne 0){throw 'Exact owner-bound shutdown refused. No revoke or startup change.'}
    }finally{$request.Dispose()}
    $until=[DateTime]::UtcNow.AddSeconds(45)
    do{
        $now=VerifyStartup
        $active=@(ExactInstalledProcesses)
        $taskBusy=$now.Task -and $now.Task.State -in @(2,4)
        if(!$active.Count -and !$taskBusy){return}
        if([DateTime]::UtcNow -ge $until){break}
        Start-Sleep -Milliseconds 250
    }while($true)
    throw 'Idle tray shutdown not confirmed. No revoke or startup change.'
}
$status=ReadPairingStatus
if($status -ceq 'unknown'){throw 'Cannot verify pairing; no changes.'}
$pairBefore=SnapshotPair
if(($status -ceq 'unpaired') -ne ($null -eq $pairBefore)){throw 'Pairing status and local receipt disagree; no changes.'}
Say 'Uninstall only this verified device: stop idle tray, revoke its authorization, remove exact startup and launcher links, archive private installation (including binaries).' '仅卸载当前已验证设备：空闲时安全关闭托盘、撤销设备授权、移除准确的自启与启动入口，备份私有安装目录（含原程序）。'
$answer=Read-Host (L 'Uninstall this device? Enter cancels [y/N]' '继续卸载本机？回车取消 [y/N]')
if($answer -cnotin @('y','Y')){throw 'Cancelled; no changes.'}
VerifySameInstall
$null=VerifyStartup
if((ReadPairingStatus) -cne $status -or (SnapshotPair) -cne $pairBefore){throw 'Pairing changed after local confirmation. No mutation.'}
StopExactTray
AssertStoppedProcesses
$now=VerifyStartup
if($now.Task -and $now.Task.State -in @(2,4)){throw 'Startup task did not become idle.'}
VerifySameInstall
if((ReadPairingStatus) -cne $status -or (SnapshotPair) -cne $pairBefore){throw 'Pairing changed while stopping. No revoke or startup removal.'}
# Native logout takes the same-prefix lock and accepts only authenticated
# affirmative revocation; no alternate transport or guessed status.
$logout=@(& $installed remote --logout-os-user --prefix $prefix)
$rc=$LASTEXITCODE
if($rc -ne 0 -or $logout.Count -ne 1){throw 'Native revocation or stopped-state lock failed; no startup or files removed.'}
if($logout[0] -cne 'Verified OS-user device revocation and local unpair. Existing local consent retained.'){
    if($status -cne 'unpaired' -or $logout[0] -cne 'Verified OS-user pairing status: unpaired.'){throw 'Native logout did not prove revocation; no startup or files removed.'}
}
if((ReadPairingStatus) -cne 'unpaired' -or (Present $pairPath)){throw 'Unpaired state not verified; private installation retained.'}
VerifySameInstall
AssertStoppedProcesses
$now=VerifyStartup
if($now.Task){
    ConfirmTrayTask $now.Task
    if($now.Task.State -in @(2,4)){throw 'Task started during cleanup; retained.'}
    # The normal current-account COM API enforces the existing task ACL.
    # Never change ACL, elevate, use force-stop, or remove by wildcard.
    $script:folder.DeleteTask($taskName,0)
    if(ExistingTask){throw 'Exact startup task still present; private installation retained.'}
}
if($linkPresent){
    ConfirmLink $script:shortcutPath 'old'
    if((Digest $script:shortcutPath) -cne $linkHash){throw 'Exact startup shortcut changed; retained.'}
    [IO.File]::Delete($script:shortcutPath)
}
if($oldPresent){
    ConfirmLink $backupPath 'old'
    if((Digest $backupPath) -cne $backupHash){throw 'Exact backup shortcut changed; retained.'}
    [IO.File]::Delete($backupPath)
}
if($reopenPresent){
    ConfirmReopenShortcut $reopen
    if((Digest $reopen) -cne $reopenHash){throw 'Exact start menu shortcut changed; retained.'}
    [IO.File]::Delete($reopen)
}
if((StartupInventory).Kind -cne 'none' -or (Present $reopen) -or (Present $backupPath) -or ($script:shortcutPath -and (Present $script:shortcutPath))){throw 'Startup/launcher removal incomplete; private installation retained.'}
AssertStoppedProcesses
VerifySameInstall
if((ReadPairingStatus) -cne 'unpaired' -or (Present $pairPath)){throw 'Local pairing changed during cleanup.'}
$archive=Join-Path $local ('ai-commander.uninstalled-'+[Guid]::NewGuid().ToString('N'))
$null=FixedPath $archive
if(Present $archive){throw 'Backup destination already exists.'}
# Same-volume no-overwrite move, keeping the private prefix and files intact.
[IO.Directory]::Move($prefix,$archive)
if((Present $prefix) -or -not(Test-Path -LiteralPath $archive -PathType Container) -or (Present (Join-Path $archive 'os-user-pair.json')) -or (Present $reopen) -or (StartupInventory).Kind -cne 'none'){throw 'Private archive moved, but final startup/pair verification uncertain; inspect the backup and owner dashboard.'}
Say ("Uninstalled. Private backup: "+$archive) ("已卸载。私有备份："+$archive)
Say 'Device authorization ended; no installed executable or launcher remains at the old path. Backup retains prior binary, configuration, and revoked state. No other personal files removed.' '设备授权已结束；旧安装路径和启动入口已移除。备份保留旧程序、配置及已撤销状态，未删除其他个人文件。'
}
