# AI Commander v0.3.0 Windows installer.
# Existing immutable v0.2.3 and prior routes are unchanged.
[CmdletBinding()]
param([switch]$ForegroundOnly,[switch]$RepairStartup,[switch]$LoginStartup,[ValidateScript({$_ -cin @('zh','en')})][string]$Locale)
$ErrorActionPreference='Stop'
$localeSpecified=$PSBoundParameters.ContainsKey('Locale')
$script:chosenLocale=if($localeSpecified){$Locale}elseif([Globalization.CultureInfo]::CurrentUICulture.TwoLetterISOLanguageName -ceq 'zh'){'zh'}else{'en'}
function L([string]$en,[string]$zh){if($script:chosenLocale -ceq 'zh'){return $zh};return $en}
function Say([string]$en,[string]$zh){Write-Host (L $en $zh)}
function ConfirmLocalOperation([string]$operation){
 $operationZh=@{INSTALL='安装';UPGRADE='升级';RECOVER='恢复升级';REPAIR='修复'}[$operation]
 $answer=Read-Host (L "Continue $operation? Official signed web updates are on by default (keeps existing setting). Enter cancels [y/N]" "继续${operationZh}？默认允许官方签名网页更新（保留已有设置），回车取消 [y/N]")
 if($answer -cnotin @('y','Y')){throw (L 'Cancelled; no installation, upgrade, stop or startup change.' '已取消；未安装、升级、停止程序或修改自启。')}
}
$approved = @{
    Version='v0.3.0'
    Source='c6abb8bebe4b505f718b293e2dc5499fdc1cf321'
    PackageUrl='https://github.com/hctty27/ai-commander/releases/download/v0.3.0/ai-commander-v0.3.0-windows-x64-agent.zip'
    ArchiveLength=6710594
    ArchiveSha='895596a4851dae4976f5dc1ad4105a05d6db28378c1534bd7937a09dc4d8b34f'
    AgentLength=11830784
    AgentSha='0a8e856ac8ebbd36e6b1a60016abf42be1133b2ffb378eb595ce81c6226024f4'
    TrayLength=4269056
    TraySha='0d02ec7fd437e9a59c80133eea7fcc03c1e172d7f31d5fe36464afdcda71779e'
    OsUserBootHelperSha='b230ac2d80d688f267443648e0e9967cca8b0867c2d87d8b3db0c90bbae41df6'
    Relay='https://ai-commander.hcsi.cc'
    ActiveForeground=$true
    TrayLifecycle=$true
    BootLifecycle=$true
    OsUserUpgrade=$true
    PairRepair=$true
    GracefulStop=$true
}
if($null -eq $approved){throw (L 'No independently approved Windows package; no prompt, download, installation or startup attempted.' '尚未批准正式 Windows 安装包；不会询问、下载、安装或启动。')}
if($ForegroundOnly -and ($RepairStartup -or $LoginStartup)){throw 'RepairStartup is an explicit persistent startup repair, not a foreground reinstall.'}
if($approved.Version -cnotmatch '^v0\.3\.0$' -or $approved.Source -cnotmatch '^[a-f0-9]{40}$' -or $approved.ArchiveSha -cnotmatch '^[a-f0-9]{64}$' -or $approved.AgentSha -cnotmatch '^[a-f0-9]{64}$' -or $approved.TraySha -cnotmatch '^[a-f0-9]{64}$' -or $approved.OsUserBootHelperSha -cnotmatch '^[a-f0-9]{64}$' -or $approved.ArchiveLength -le 0 -or $approved.ArchiveLength -gt 512MB -or $approved.AgentLength -le 0 -or $approved.AgentLength -gt 512MB -or $approved.TrayLength -le 0 -or $approved.TrayLength -gt 64MB -or $approved.ActiveForeground -ne $true -or $approved.TrayLifecycle -ne $true -or $approved.BootLifecycle -ne $true -or $approved.OsUserUpgrade -ne $true -or $approved.PairRepair -ne $true -or $approved.GracefulStop -ne $true){throw 'Approved package pins or independent capability evidence incomplete.'}
$old=@{Version='v0.2.3';AgentSha='807b4f28cd5abd3de4faaaa6999f7b455c3530c252cdfcea06a0d3cd0f097a5a';AgentLength=11065856;TraySha='7e619554a26e3f704b2bd0c66d23b12f6c3ddd7b07800496f47ac0a046a4c0ee';TrayLength=941056;GracefulStop=$false}
$expectedUrl='https://github.com/hctty27/ai-commander/releases/download/'+$approved.Version+'/ai-commander-'+$approved.Version+'-windows-x64-agent.zip'
if($approved.PackageUrl -cne $expectedUrl){throw 'Approved archive URL does not match exact immutable version.'}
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
function SelectStartupMode {
 if($ForegroundOnly){return 'foreground'}
 if($LoginStartup){return 'tray'}
 if($tokenElevationType -ne 1 -or $id.Name.Split('\')[0] -ine [Environment]::MachineName){return 'tray'}
 try{
   $account=Get-LocalUser -SID $id.User
   $member=@(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop|Where-Object {$_.SID.Value -eq $id.User.Value})
   if($account.Enabled -and $member.Count -eq 0){return 'boot'}
 }catch{}
 # Unknown membership/policy never silently promises no-login startup.
 return 'tray'
}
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
$localePath=Join-Path $prefix 'tray-locale.txt'
if(!$localeSpecified -and (Test-Path -LiteralPath $localePath)){
 try{
   PrivateFile $localePath 3
   $stream=[IO.File]::Open($localePath,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
   try{if($stream.Length -ne 3){throw 'invalid locale preference length'};$bytes=New-Object byte[] 3;if($stream.Read($bytes,0,3) -ne 3){throw 'invalid locale preference bytes'};$value=[Text.UTF8Encoding]::new($false,$true).GetString($bytes)}finally{$stream.Dispose()}
   if($value -ceq ('zh'+[char]10)){$script:chosenLocale='zh'}elseif($value -ceq ('en'+[char]10)){$script:chosenLocale='en'}else{throw 'invalid locale preference enum'}
 }catch{Write-Warning (L 'Stored language preference could not be verified; using system language.' '无法验证已保存的语言偏好，将使用系统语言。')}
}
$name=[Environment]::MachineName
if([string]::IsNullOrWhiteSpace($name) -or $name.Length -gt 64 -or $name -match '[\x00-\x1f\x7f]'){throw 'Invalid local device name.'}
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
function ObserveTray {
 if(-not(Test-Path -LiteralPath $trayExe)){return 'absent'}
 $item=Get-Item -LiteralPath $trayExe -Force
 if($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $item.Length -notin @($old.TrayLength,$approved.TrayLength)){throw 'Existing tray is not a bounded approved ordinary file.'}
 $digest=Digest $trayExe
 if($digest -ceq $old.TraySha){VerifyImage $trayExe $old.TraySha $old.TrayLength}
 elseif($digest -ceq $approved.TraySha){VerifyImage $trayExe $approved.TraySha $approved.TrayLength}
 else{throw 'Existing tray is not an approved v0.2.3 or target image.'}
 if([IO.File]::GetAccessControl($trayExe).GetOwner([Security.Principal.SecurityIdentifier]).Value -cne $sid){throw 'Tray executable owner differs from paired ordinary account.'}
 return $digest
}
function PublishTray([string]$stage,[string]$expected){
 if((ObserveTray) -cne $expected){throw 'Tray changed after local confirmation; use the same approved installer to recover.'}
 $journal=Join-Path $prefix '.tray-upgrade.json'
 if($expected -ceq $approved.TraySha -and -not(Test-Path -LiteralPath $journal)){VerifyTray;return}
 $candidate=Join-Path $stage 'agent-tray.exe'
 VerifyImage $candidate $approved.TraySha $approved.TrayLength
 $artifact=Join-Path $stage 'agent.exe'
 VerifyImage $artifact $approved.AgentSha $approved.AgentLength
 & $artifact upgrade-tray --prefix $prefix --tray-source $candidate --sha256 $approved.TraySha --from-sha256 $expected
 if($LASTEXITCODE -ne 0){throw 'Native tray publication refused or interrupted. No startup was changed; use the same approved installer to recover.'}
 VerifyTray
 if(Test-Path -LiteralPath $journal){throw 'Tray publication recovery is incomplete.'}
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
function PublishReopenShortcut {
 VerifyTray
 $destination=ReopenShortcutPath
 if(Test-Path -LiteralPath $destination){ConfirmReopenShortcut $destination;return}
 $temp=Join-Path $prefix ('.reopen-'+[Guid]::NewGuid().ToString('N')+'.lnk')
 try{
   $link=$script:wsh.CreateShortcut($temp)
   $link.TargetPath=$trayExe;$link.Arguments=$trayArgs;$link.WorkingDirectory=$prefix;$link.WindowStyle=1
   $link.Description='AI Commander - open visible tray controller';$link.Save()
   ConfirmReopenShortcut $temp
   [IO.File]::Move($temp,$destination)
   ConfirmReopenShortcut $destination
 }finally{if(Test-Path -LiteralPath $temp){[IO.File]::Delete($temp)}}
}
function RestoreOldShortcut {
 if((Test-Path -LiteralPath $backupPath) -and $script:shortcutPath -and -not(Test-Path -LiteralPath $script:shortcutPath) -and -not(ExistingTask)){
   ConfirmLink $backupPath 'old';[IO.File]::Move($backupPath,$script:shortcutPath)
   ConfirmLink $script:shortcutPath 'old'
 }
}
# A distinct type name permits a corrected installer in the same PowerShell
# session as the original v0.2.1. The file remains opened READ/share READ;
# native atomic replacement may temporarily hold DELETE access.
function InitializeTrayStatusReader {
if(-not ('AicTrayStatusHandleV021R1' -as [type])){
Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Text;
using System.Runtime.InteropServices;
using System.ComponentModel;
using Microsoft.Win32.SafeHandles;
public static class AicTrayStatusHandleV021R1 {
 [StructLayout(LayoutKind.Sequential)] struct Info {
  public uint attributes,createLow,createHigh,accessLow,accessHigh,writeLow,writeHigh,volume,sizeHigh,sizeLow,links,indexHigh,indexLow;
 }
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetFileInformationByHandle(SafeFileHandle file,out Info info);
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)] static extern uint GetFinalPathNameByHandleW(SafeFileHandle file,StringBuilder path,uint length,uint flags);
 public sealed class Snapshot {
  public string Identity;
  public long Size;
  public DateTime LastWriteTimeUtc;
 }
 public static Snapshot Inspect(SafeFileHandle file,string expected){
  Info i;
  if(!GetFileInformationByHandle(file,out i))throw new Win32Exception(Marshal.GetLastWin32Error());
  if((i.attributes&(0x10|0x400))!=0||i.links!=1||i.sizeHigh!=0||i.sizeLow>64)
   throw new IOException("Tray status must be a bounded single-link ordinary file.");
  StringBuilder actual=new StringBuilder(32768);
  uint n=GetFinalPathNameByHandleW(file,actual,(uint)actual.Capacity,0);
  if(n==0)throw new Win32Exception(Marshal.GetLastWin32Error());
  if(n>=actual.Capacity||!String.Equals(actual.ToString(),expected,StringComparison.OrdinalIgnoreCase))
   throw new IOException("Opened tray status is not the exact local installation file.");
  long modified=checked((long)(((ulong)i.writeHigh<<32)|i.writeLow));
  return new Snapshot{
   Identity=i.volume.ToString("x8")+":"+i.indexHigh.ToString("x8")+i.indexLow.ToString("x8"),
   Size=i.sizeLow,LastWriteTimeUtc=DateTime.FromFileTimeUtc(modified)
  };
 }
}
'@
}
}
function AssertHeldTrayStatusPrivate([IO.FileStream]$stream){
 $acl=$stream.GetAccessControl()
 $rules=@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
 if($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -cne $id.User.Value -or -not $acl.AreAccessRulesProtected -or $rules.Count -ne 1 -or $rules[0].IdentityReference.Value -cne $id.User.Value -or $rules[0].AccessControlType -ne 'Allow' -or $rules[0].IsInherited -or [int]$rules[0].FileSystemRights -ne 0x13019f){
   throw 'Opened tray status is not protected for the exact current ordinary account.'
 }
}
function IsTraySharingViolation([Exception]$error){
 while($null -ne $error){
   # Exactly ERROR_SHARING_VIOLATION (32), not all IOException or access errors.
   if(($error -is [IO.IOException] -and $error.HResult -eq -2147024864) -or
      ($error -is [System.ComponentModel.Win32Exception] -and $error.NativeErrorCode -eq 32)){return $true}
   $error=$error.InnerException
 }
 return $false
}
function ReadFreshTrayStatus([DateTime]$started){
 $path=Join-Path $prefix 'tray-status.txt'
 $expected='\\?\'+$path
 for($attempt=0;$attempt -lt 4;$attempt++){
   $stream=$null
   try{
     $null=FixedPath $prefix
     if(-not(Test-Path -LiteralPath $path -ErrorAction Stop)){return $null}
     # Retain the named path/ACL guard, then validate the actual held handle
     # before reading. A replaced/hard-linked/invalid file is never ready.
     PrivateFile $path 64
     InitializeTrayStatusReader
     $stream=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
     $before=[AicTrayStatusHandleV021R1]::Inspect($stream.SafeFileHandle,$expected)
     AssertHeldTrayStatusPrivate $stream
     if($stream.Length -ne $before.Size){throw 'Held tray status length changed.'}
     $reader=[IO.StreamReader]::new($stream,[Text.UTF8Encoding]::new($false,$true),$false,128,$true)
     try{$text=$reader.ReadToEnd()}finally{$reader.Dispose()}
     $after=[AicTrayStatusHandleV021R1]::Inspect($stream.SafeFileHandle,$expected)
     AssertHeldTrayStatusPrivate $stream
     if($after.Identity -cne $before.Identity -or $after.Size -ne $before.Size -or $after.LastWriteTimeUtc -ne $before.LastWriteTimeUtc){throw 'Held tray status changed during read.'}
     if($text -cnotmatch '\AAIC_TRAY_STATUS_V1\nstage=(1[0-9])\nstate=([0-5])\n\z'){throw 'Unexpected tray status format; never interpret as ready.'}
     if($after.LastWriteTimeUtc -lt $started){return $null}
     return @{Stage=[int]$Matches[1];State=[int]$Matches[2]}
   }catch{
     if(-not(IsTraySharingViolation $_.Exception)){throw}
     if($attempt -eq 3){return $null}
   }finally{
     if($null -ne $stream){$stream.Dispose()}
   }
   # A status writer can briefly hold DELETE access during a verified
   # atomic replace. The outer readiness poll remains bounded; no task is
   # re-registered/stopped and no weaker share or ACL is used.
   Start-Sleep -Milliseconds 50
 }
 return $null
}
function DemandStart($task,[string]$mode){
 if($task.State -in @(2,4)){throw 'Exact startup task is already queued/running; no duplicate start.'}
 if($mode -ceq 'boot'){ConfirmBootTask $task}else{ConfirmTrayTask $task}
 $scheduler=[IO.Path]::Combine([Environment]::GetFolderPath('System'),'schtasks.exe')
 $started=[DateTime]::UtcNow
 & $scheduler /Run /TN ('\'+$taskName)
 if($LASTEXITCODE -ne 0){throw "Scheduler demand-start rejected (exit $LASTEXITCODE)."}
 $deadline=[DateTime]::UtcNow.AddSeconds(20)
 do{Start-Sleep -Milliseconds 200;$actual=$script:folder.GetTask($taskName);if($actual.State -eq 4){break}}while([DateTime]::UtcNow -lt $deadline)
 if($mode -ceq 'boot'){ConfirmBootTask $actual}else{ConfirmTrayTask $actual}
 if($actual.State -ne 4){throw "Exact startup task did not remain running (state $($actual.State), last result $($actual.LastTaskResult))."}
 if($mode -ceq 'boot'){
   Say 'Exact ordinary account boot task running. Actual unattended reboot remains unverified; confirm device online.' '当前普通账户的开机任务运行中；尚未验证无人登录重启，请在管理页面确认设备在线。'
 }else{
   $until=[DateTime]::UtcNow.AddSeconds(15)
   $status=$null
   do{
     $status=ReadFreshTrayStatus $started
     if($status -and $status.State -in @(1,4,5)){break}
     Start-Sleep -Milliseconds 200
   }while([DateTime]::UtcNow -lt $until)
   if($status -and $status.Stage -eq 19 -and $status.State -eq 1){
     Say 'Exact same-account tray reports authenticated native readiness. Confirm online in dashboard; actual sign-in after reboot not yet verified.' '当前账户托盘已验证本机连接就绪。请在管理页面确认在线；实际重启后登录仍需验证。'
   }elseif($status -and $status.State -in @(4,5)){
     throw "Exact tray reported stopped/failure stage $($status.Stage), state $($status.State). Inspect task $taskName and visible tray; no duplicate or force-stop."
   }else{
     Write-Warning 'Exact sign-in task is running, but fresh native readiness is not confirmed. Use the visible tray Status/Exit and dashboard; no duplicate launch.'
   }
 }
}
function StartTrayTask([string]$kind){
 VerifyTray
 if($kind -ceq 'tray-task'){
   $existing=ExistingTask
   if(!$existing){throw 'Expected existing tray task changed.'}
   DemandStart $existing 'tray';return
 }
 if($kind -ceq 'old'){
   if(!$script:shortcutPath){throw 'Prior known Startup folder unavailable.'}
   ConfirmLink $script:shortcutPath 'old'
   if(Test-Path -LiteralPath $backupPath){throw 'Existing shortcut backup collision.'}
   $oldHash=Digest $script:shortcutPath
   [IO.File]::Move($script:shortcutPath,$backupPath)
   try{ConfirmLink $backupPath 'old';if((Digest $backupPath) -cne $oldHash){throw 'Prior shortcut changed during move.'}}
   catch{RestoreOldShortcut;throw}
 }elseif($kind -ceq 'recover-link'){ConfirmLink $backupPath 'old'}
 elseif($kind -cne 'none'){throw 'Unexpected startup migration mode.'}
 $registered=$null
 try{
   if((ExistingTask) -or ($script:shortcutPath -and (Test-Path -LiteralPath $script:shortcutPath))){throw 'Competing startup appeared; no task registered.'}
   $d=$script:svc.NewTask(0)
   $d.RegistrationInfo.Description='AI Commander visible same-account tray, interactive sign-in'
   $d.Principal.UserId=$sid;$d.Principal.LogonType=3;$d.Principal.RunLevel=0
   $d.Settings.Enabled=$true;$d.Settings.AllowDemandStart=$true;$d.Settings.ExecutionTimeLimit='PT0S'
   $d.Settings.MultipleInstances=2;$d.Settings.DisallowStartIfOnBatteries=$false;$d.Settings.StopIfGoingOnBatteries=$false
   $d.Settings.StartWhenAvailable=$false
   $trigger=$d.Triggers.Create(9);$trigger.UserId=$sid;$trigger.Delay='PT20S';$trigger.Enabled=$true
   $exec=$d.Actions.Create(0);$exec.Path=$canonicalPrefix+'\agent-tray.exe';$exec.Arguments=$trayArgs;$exec.WorkingDirectory=$canonicalPrefix
   $sddl="O:$($sid)D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;$sid)"
   $registered=$script:folder.RegisterTaskDefinition($taskName,$d,18,$id.Name,$null,3,$sddl)
   ConfirmTrayTask $registered
   DemandStart $registered 'tray'
   if(Test-Path -LiteralPath $backupPath){Say 'Prior verified shortcut is retained outside Startup for explicit recovery; it cannot create a duplicate sign-in launch.' '原快捷方式保留在启动目录之外以便明确恢复，不会导致登录时重复启动。'}
 }catch{
   if($registered){
     try{
       $actual=ExistingTask;ConfirmTrayTask $actual
       if($actual.State -in @(2,4)){Write-Warning 'Exact new task is running/queued; no force-stop or competing shortcut restoration.'}
       else{$script:folder.DeleteTask($taskName,0)}
     }catch{Write-Warning 'Exact task could not be confirmed for rollback; no force-stop or deletion.'}
   }
   RestoreOldShortcut
   throw
 }
}

function DownloadPackage {
$stage=Join-Path $local ('aic-os-user-download-'+[Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $stage -ErrorAction Stop|Out-Null
try{
    $zip=Join-Path $stage 'package.zip'
    Invoke-WebRequest -Uri $approved.PackageUrl -UseBasicParsing -OutFile $zip -TimeoutSec 120 -MaximumRedirection 5
    if((Get-Item -LiteralPath $zip).Length -ne $approved.ArchiveLength -or (Digest $zip) -cne $approved.ArchiveSha){throw 'Approved package checksum mismatch; nothing installed.'}
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $expected=@('agent.exe','agent-tray.exe','windows-boot-task.ps1','windows-os-user-boot-task.ps1','windows-device-install.md','LICENSE','PREVIEW-NOTES.md','BUILD-INFO.txt','SHA256SUMS')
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
    if($hashes.Count -ne 8 -or $hashes['agent.exe'] -cne $approved.AgentSha -or (Get-Item -LiteralPath (Join-Path $stage 'agent.exe')).Length -ne $approved.AgentLength){throw 'Approved native image pin mismatch.'}
    if($hashes['windows-os-user-boot-task.ps1'] -cne $approved.OsUserBootHelperSha){throw 'Approved OS-user boot helper checksum mismatch; nothing installed.'}
    if($hashes['agent-tray.exe'] -cne $approved.TraySha -or (Get-Item -LiteralPath (Join-Path $stage 'agent-tray.exe')).Length -ne $approved.TrayLength){throw 'Exact tray package pin mismatch.'}
    $info=[IO.File]::ReadAllLines((Join-Path $stage 'BUILD-INFO.txt'))
    if(('source_commit='+$approved.Source) -cnotin $info -or 'windows_unattended_reboot_verified=false' -cnotin $info){throw 'Unexpected approved build information.'}
 return $stage
 }catch{Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction Stop;throw}
}
function StartBoot {
# Fixed XML is only bounded local task data. The elevated helper never
# registers supplied XML: it validates expected fields and builds COM
# task settings itself, tied to the exact verified ordinary account.
$xml=[xml]'<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"><Principals><Principal id="ordinary"><UserId/><LogonType>Password</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal></Principals><Triggers><BootTrigger><Enabled>true</Enabled></BootTrigger></Triggers><Actions Context="ordinary"><Exec><Command/><Arguments/><WorkingDirectory/></Exec></Actions></Task>'
$ns=[Xml.XmlNamespaceManager]::new($xml.NameTable)
$ns.AddNamespace('t','http://schemas.microsoft.com/windows/2004/02/mit/task')
$xml.SelectSingleNode('/t:Task/t:Principals/t:Principal/t:UserId',$ns).InnerText=$id.User.Value
$xml.SelectSingleNode('/t:Task/t:Actions/t:Exec/t:Command',$ns).InnerText=$canonicalImage
$xml.SelectSingleNode('/t:Task/t:Actions/t:Exec/t:Arguments',$ns).InnerText=$expectedArgs
$xml.SelectSingleNode('/t:Task/t:Actions/t:Exec/t:WorkingDirectory',$ns).InnerText=$canonicalPrefix
$definition=$xml.OuterXml
if($definition.Length -gt 65536){throw 'Exact task definition exceeds bound.'}
function TextDigest([string]$text){
    $sha=[Security.Cryptography.SHA256]::Create()
    try{return [BitConverter]::ToString($sha.ComputeHash([Text.UTF8Encoding]::new($false,$true).GetBytes($text))).Replace('-','').ToLowerInvariant()}
    finally{$sha.Dispose()}
}
$plan=@{
    OwnerSid=$id.User.Value;Prefix=$canonicalPrefix;DefinitionXml=$definition;DefinitionHash=(TextDigest $definition)
    Url=$approved.PackageUrl;ArchiveHash=$approved.ArchiveSha;ArchiveLength=$approved.ArchiveLength;AgentHash=$approved.AgentSha;HelperHash=$approved.OsUserBootHelperSha;LaunchHash=$receiptHash;PairHash=$pairHash
}
Say 'Actual native readiness and stopped state verified. Windows will request necessary administrator authorization and this same ordinary account password for its startup task. No separate local YES or account-rights grant.' '本机连接与停止状态均已验证。Windows 将要求必要的管理员确认和当前普通账户密码来配置启动任务；不再要求额外本机确认或新增账户权限。'
$encodedData=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(($plan|ConvertTo-Json -Compress)))
# Comments omitted from the encoded fixed bootstrap to retain Windows command-line headroom.
$fixedBootstrap=@'
$ErrorActionPreference='Stop'
$adminIdentity=[Security.Principal.WindowsIdentity]::GetCurrent()
$adminPrincipal=[Security.Principal.WindowsPrincipal]::new($adminIdentity)
if(-not $adminPrincipal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -or $adminIdentity.User.Value -in @('S-1-5-18','S-1-5-19','S-1-5-20') -or $adminIdentity.User.Value -eq $plan.OwnerSid){
    throw 'Separate interactive local administrator authorization required.'
}
if($plan.OwnerSid -cnotmatch '^S-1-5-21-[0-9-]+$' -or $plan.DefinitionHash -cnotmatch '^[0-9a-f]{64}$' -or $plan.LaunchHash -cnotmatch '^[0-9a-f]{64}$' -or $plan.PairHash -cnotmatch '^[0-9a-f]{64}$' -or $plan.ArchiveHash -cnotmatch '^[0-9a-f]{64}$' -or $plan.AgentHash -cnotmatch '^[0-9a-f]{64}$' -or $plan.HelperHash -cnotmatch '^[0-9a-f]{64}$' -or $plan.Url -cnotmatch '^https://github\.com/hctty27/ai-commander/releases/download/v[0-9A-Za-z.+-]+/ai-commander-v[0-9A-Za-z.+-]+-windows-x64-agent\.zip$'){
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
    $helper=Join-Path $stage 'windows-os-user-boot-task.ps1'
    try{
        $members=@($archive.Entries|Where-Object {$_.FullName -ceq 'windows-os-user-boot-task.ps1'})
        if($members.Count -ne 1 -or $members[0].Length -gt 1MB){throw 'Invalid verified helper archive member.'}
        $src=$members[0].Open()
        try{
            $dst=[IO.File]::Open($helper,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
            try{$src.CopyTo($dst)}finally{$dst.Dispose()}
        }finally{$src.Dispose()}
    }finally{$archive.Dispose()}
    if((VerifiedHash $helper) -cne $plan.HelperHash){throw 'Approved helper failed independent elevated verification.'}
    $raw=[string]$plan.DefinitionXml
    if($raw.Length -gt 65536 -or $raw -match '<!DOCTYPE|<!ENTITY'){throw 'Unsafe bounded task definition.'}
    $definition=Join-Path $stage 'boot.xml'
    [IO.File]::WriteAllText($definition,$raw,[Text.UTF8Encoding]::new($false,$true))
    if((VerifiedHash $definition) -cne $plan.DefinitionHash){throw 'Exact task definition digest differs from local consent.'}
    $xml=[xml]$raw
    $ns=[Xml.XmlNamespaceManager]::new($xml.NameTable);$ns.AddNamespace('t','http://schemas.microsoft.com/windows/2004/02/mit/task')
    $owners=$xml.SelectNodes('/t:Task/t:Principals/t:Principal/t:UserId',$ns)
    $prefixes=$xml.SelectNodes('/t:Task/t:Actions/t:Exec/t:WorkingDirectory',$ns)
    if($owners.Count -ne 1 -or $owners[0].InnerText -cne $plan.OwnerSid -or $prefixes.Count -ne 1 -or $prefixes[0].InnerText -cne $plan.Prefix){throw 'Task SID or canonical prefix changed since local approval.'}
    & $helper -Definition $definition -Sha256 $plan.AgentHash -ApprovedOwnerSid $plan.OwnerSid -ApprovedDefinitionHash $plan.DefinitionHash -ApprovedLaunchHash $plan.LaunchHash -ApprovedPairHash $plan.PairHash
}finally{
    Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction Stop
}
'@
$prefixCode='$ErrorActionPreference=''Stop''; $env:PSModulePath=[IO.Path]::Combine($PSHOME,''Modules''); $env:Path=[Environment]::GetFolderPath(''System''); [IO.Directory]::SetCurrentDirectory([Environment]::GetFolderPath(''System'')); $plan=([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('''+$encodedData+'''))|ConvertFrom-Json)'
$encodedCommand=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($prefixCode+[Environment]::NewLine+$fixedBootstrap))
$powershell=[IO.Path]::Combine([Environment]::GetFolderPath('System'),'WindowsPowerShell\v1.0\powershell.exe')
if($encodedCommand.Length -gt 28000){throw 'Admin invocation exceeds safe Windows command-line bound; installation and pairing retained.'}
try{
    $elevated=Start-Process -FilePath $powershell -Verb RunAs -ArgumentList @('-NoProfile','-EncodedCommand',$encodedCommand) -WorkingDirectory ([Environment]::GetFolderPath('System')) -PassThru
    $null=$elevated.Handle
    $elevated.WaitForExit()
    if($null -eq $elevated.ExitCode -or $elevated.ExitCode -ne 0){throw 'Trusted ordinary-account startup registration did not report success.'}
}catch{throw ('Windows startup not confirmed. Exact installation and pairing are retained; no force-stop or account-rights grant was attempted. Inspect the exact task if registration was reached. '+$_.Exception.Message)}
Say 'The trusted helper reported the exact ordinary-account startup task running. Confirm the device online in the authenticated dashboard. Actual unattended reboot remains unverified.' '可信安装助手已确认普通账户的启动任务运行。请在已登录的管理页面确认设备在线；无人登录重启尚未验证。'
}
function PolicySnapshot($config){
 $g=$config.os_user_grant
 return ([ordered]@{version=$config.version;relay=[string]$config.relay;root=[string]$config.root;name=[string]$config.name;allow_write=[bool]$config.allow_write;allow_remote_https=[bool]$config.allow_remote_https;access_mode=[string]$g.access_mode;consent_version=$g.consent_version;consent_subject=[string]$g.consent_subject;cwd=[string]$g.cwd;relay_origin=[string]$g.relay_origin}|ConvertTo-Json -Compress)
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
# Only an explicitly locally confirmed setup operation can call this
# helper. The old v0.2.3 tray had no owner-bound graceful-stop endpoint;
# never post messages to a recyclable HWND or terminate any process/task.
function StopApprovedTrayAfterConsent {
 $before=StartupInventory
 if($before.Kind -cne $inventory.Kind){throw 'Startup configuration changed before confirmed operation; no stop or duplicate attempted.'}
 $matches=@(ExactInstalledProcesses)
 $busy=$before.Task -and $before.Task.State -in @(2,4)
 if(!$matches.Count -and !$busy){return}
 if($operation -cnotin @('UPGRADE','RECOVER','REPAIR')){throw 'No locally confirmed stopped-device operation.'}
 if($mode -cne 'tray'){throw 'Stop the existing exact boot or foreground session through its normal local controls, then retry. No task or process was terminated.'}
 $runningTray=@($matches|Where-Object {$_.ExecutablePath -ieq $trayExe -or $_.ExecutablePath -ceq ($canonicalPrefix+'\agent-tray.exe')})
 if($runningTray.Count -ne 1){throw 'No single exact running tray is available for graceful stop. Exit the existing tray or Ctrl+C in foreground, then retry. No force-stop.'}
 $pin=$null
 if($observedTray -ceq $old.TraySha -and $old.GracefulStop){$pin=$old}
 elseif($observedTray -ceq $approved.TraySha -and $approved.GracefulStop){$pin=$approved}
 if(!$pin){throw (L 'This older exact tray has no verified graceful-stop endpoint. Right-click AI Commander and choose Exit once, then rerun this installer. Future compatible trays can stop automatically. No process was stopped.' '此旧版托盘没有经过验证的自动停止接口。请右键 AI Commander 选择退出一次，再重新运行安装命令。后续兼容版本可以自动停止。本次未停止进程。')}
 if((ObserveTray) -cne $pin.TraySha){throw 'Exact tray image changed before graceful request.'}
 VerifyImage $trayExe $pin.TraySha $pin.TrayLength
 $session=[Diagnostics.Process]::GetCurrentProcess().SessionId
 foreach($proc in $matches){
   $owner=Invoke-CimMethod -InputObject $proc -MethodName GetOwnerSid -ErrorAction Stop
   if($owner.ReturnValue -ne 0 -or $owner.Sid -cne $sid -or [int]$proc.SessionId -ne $session){throw 'Running process is not the current ordinary account/session; no graceful request sent.'}
 }
 # The verified installed tray checks its own mapped SHA, exact private
 # prefix/owner SID, and actual protected DACL on its same-prefix event.
 # A zero exit means only that the request was submitted, NOT stopped.
 Say 'Requesting safe shutdown of the exact existing tray and its owned native session...' '正在安全关闭当前托盘和它管理的本机会话……'
 $request=Start-Process -FilePath $trayExe -ArgumentList @('--request-stop','--prefix',('"'+$prefix+'"'),'--sha256',$pin.TraySha) -WorkingDirectory $prefix -PassThru
 try{
   $null=$request.Handle
   if(!$request.WaitForExit(10000)){throw 'Graceful request not confirmed; no upgrade attempted and no process forced to exit.'}
   $request.WaitForExit()
   if($request.ExitCode -ne 0){throw 'Exact owner-bound graceful stop endpoint refused. Use the visible tray Exit and retry; no forced stop.'}
 }finally{$request.Dispose()}
 $until=[DateTime]::UtcNow.AddSeconds(45)
 do{
   $now=StartupInventory
   if($now.Kind -cne $inventory.Kind){throw 'Startup configuration changed while waiting; no image change attempted.'}
   $active=@(ExactInstalledProcesses)
   $taskBusy=$now.Task -and $now.Task.State -in @(2,4)
   if(!$active.Count -and !$taskBusy){
     AssertStoppedProcesses
     Say 'Exact tray/native process and task are stopped. Pairing and startup definition retained.' '托盘、本机进程与启动任务已安全停止。配对和自启设置保留。'
     return
   }
   if([DateTime]::UtcNow -ge $until){break}
   Start-Sleep -Milliseconds 250
 }while($true)
 throw (L 'Graceful stop is not confirmed (an existing pairing transaction may be busy). Use the visible tray Exit and retry. No forced stop or image change.' '未确认安全停止（可能有配对操作正在进行）。请从托盘选择退出后重试，未强制停止或修改程序。')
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
function RepairPairing([string]$knownStatus){
 if($knownStatus -cnotin @('revoked','unpaired')){throw 'Authenticated revoked or unpaired state was not confirmed; pairing retained.'}
 AssertStoppedProcesses
 if((ReadPairingStatus) -cne $knownStatus){throw 'Pairing state changed or could not be authenticated; no repair attempted.'}
 Say 'Approve the new pairing code in your authenticated owner dashboard. Local account, working directory, device name and startup definition are retained.' '请在已登录的管理页面批准新配对码。本机账户、工作目录、设备名称和自启设置将保留。'
 & $installed remote --repair-os-user-pair --prefix $prefix
 if($LASTEXITCODE -ne 0){throw 'Pairing repair not completed; existing local state retained. No startup changed.'}
 if((ReadPairingStatus) -cne 'paired'){throw 'New pairing status could not be authenticated; no startup changed.'}
}
$existing=Test-Path -LiteralPath $prefix
$operation='INSTALL';$observed=$null;$priorPolicy=$null;$pairBefore=$null;$expectedName=$name
$mode=SelectStartupMode
$inventory=@{Kind='none'};$observedTray='absent';$trayRecovery=$false;$pairStatus='unknown';$pairConsent=$false
if($existing){
 $null=FixedPath $prefix
 $metadata=Get-Item -LiteralPath $installed -Force
 if($metadata.PSIsContainer -or ($metadata.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $metadata.Length -notin @(10805760,10830336,10930688,$old.AgentLength,$approved.AgentLength)){throw 'Existing image is not a bounded approved ordinary file.'}
 $observed=Digest $installed
 if($observed -ceq '0660218a32f72a7db08bac8310797d0cf19bb41c3b734fa6ee3d993c6389d01d'){throw 'First use the immutable v0.2.1 then v0.2.2 and v0.2.3 installers, then approve this exact upgrade.'}
 if($observed -ceq 'a12864c4caba00a299c555576c0da2023d987ed7455acc08cd6359f8d800d866'){throw 'First use the immutable v0.2.2 then v0.2.3 installers, then approve this exact upgrade.'}
 if($observed -ceq '3cc20d732b4ffe1550b40b574af0bad9bbb7770d36d10abd6d5a9fa5cb956e48'){throw 'First use the immutable v0.2.3 installer, then approve this exact upgrade.'}
 $observedTray=ObserveTray
 $trayJournal=Join-Path $prefix '.tray-upgrade.json'
 $trayRecovery=Test-Path -LiteralPath $trayJournal
 if($trayRecovery){PrivateFile $trayJournal 4096}
 if($observed -ceq $old.AgentSha){VerifyImage $installed $old.AgentSha $old.AgentLength}
 elseif($observed -ceq $approved.AgentSha){VerifyImage $installed $approved.AgentSha $approved.AgentLength}
 else{throw 'Existing executable is not an approved v0.2.3 or target image; nothing changed.'}
 $config=ReadLaunch $launch
 $journalPath=Join-Path $prefix '.upgrade.json'
 if(Test-Path -LiteralPath $journalPath){
   $journal=ReadLaunch $journalPath
   if($journal.new_sha256 -cne $approved.AgentSha -or $journal.old.sha256 -cne $old.AgentSha -or $config.sha256 -cnotin @($old.AgentSha,$approved.AgentSha) -or $RepairStartup){throw 'Interrupted upgrade requires this exact target and ordinary rerun; no startup repair or other image allowed.'}
   $operation='RECOVER'
 }elseif($observed -ceq $approved.AgentSha){
   $null=AssertLocalV3 $launch '' $approved.AgentSha
   if($trayRecovery -or $observedTray -ceq $old.TraySha){if($RepairStartup){throw 'Use the normal installer to recover exact tray upgrade.'};$operation='RECOVER'}
   else{
     $pairStatus=ReadPairingStatus
     if($pairStatus -ceq 'paired' -and !$RepairStartup){Say "AI Commander $($approved.Version) already up to date. Pairing is valid; nothing changed." "AI Commander $($approved.Version) 已是最新版本，配对有效，没有更改。";return}
     if($pairStatus -ceq 'unknown'){
       if(!$RepairStartup){Say "AI Commander $($approved.Version) already installed. Pairing status unavailable; nothing changed." "AI Commander $($approved.Version) 已安装；配对状态暂无法确认，没有更改。";return}
       throw 'Pairing status unavailable; no startup repair or re-pair attempted.'
     }
     $operation='REPAIR'
     $pairConsent=$pairStatus -cin @('revoked','unpaired')
   }
 }else{
   if($RepairStartup){throw 'Run the normal installer to approve the exact version upgrade before startup repair.'}
   $operation='UPGRADE'
 }
 $null=AssertLocalV3 $launch '' $config.sha256
 if($operation -ne 'RECOVER' -and $config.sha256 -cne $observed){throw 'Existing image/launch digest mismatch; nothing changed.'}
 $priorPolicy=PolicySnapshot $config;$expectedName=[string]$config.name
 $pairBefore=SnapshotPair
 if($null -eq $pairBefore -and ($operation -ne 'REPAIR' -or $pairStatus -cne 'unpaired')){throw 'Missing existing pairing; exact upgrade or startup repair cannot proceed.'}
 if($ForegroundOnly){throw 'Existing startup and pairing are retained; invoke the native foreground/tray explicitly instead of switching setup mode.'}
 InitStartup;$inventory=StartupInventory
 if($inventory.Kind -ceq 'boot'){$mode='boot'}
 elseif($inventory.Kind -in @('old','recover-link','tray-task')){$mode='tray'}
 # Running exact tray is handled only after the single explicit local confirmation.
 if($LoginStartup -and $inventory.Kind -ceq 'boot'){throw 'Existing boot task will not be silently converted to a sign-in task.'}
 if($mode -ceq 'tray'){
   if($observedTray -ceq $approved.TraySha){VerifyTray}
   $reopen=ReopenShortcutPath;if(Test-Path -LiteralPath $reopen){ConfirmReopenShortcut $reopen}
 }elseif($observedTray -cne 'absent' -or $trayRecovery){throw 'Unexpected existing tray or tray journal with boot mode; no change.'}
 # Do not stop anything before the local confirmation.
} elseif($RepairStartup){throw 'No existing installation to repair. Run fresh installation instead.'}
else{
 if($mode -ne 'foreground'){InitStartup;$inventory=StartupInventory;if($inventory.Kind -cne 'none'){throw 'A prior startup definition already exists for this prefix; no fresh install attempted.'}}
}
Say "AI Commander $($approved.Version) - Windows x64; account: $($id.Name); installation: $prefix" "AI Commander $($approved.Version) - Windows x64；账户：$($id.Name)；安装目录：$prefix"
if($operation -ceq 'INSTALL'){Say 'This requests full file/terminal authority of this current ordinary OS account, subject to actual OS permissions and ChatGPT authorization. No Administrator/SYSTEM or individual directory/command list.' '本安装请求当前普通 Windows 账户可访问的文件和终端权限，并遵守实际系统权限及 ChatGPT 授权。不使用 Administrator/SYSTEM，不需要逐目录或逐命令选择。'}
else{
 Say 'Existing device name, local consent and authorization scope are retained. Exact compatible tray stops safely only after confirmation; no forced stop or automatic revocation.' '保留原设备名称、本机同意及授权范围。仅在确认后安全停止兼容托盘，不强制结束进程或自动撤销配对。'
 if($pairConsent){Say 'The relay confirmed revocation or local absence. Continuing approves a new owner pairing; no pairing is removed on unknown status.' '服务端已确认撤销或本机未配对。继续即同意重新配对；未知状态不会删除现有配对。'}
}
if($operation -ceq 'INSTALL' -or $pairConsent -or $operation -cin @('UPGRADE','RECOVER')){
 Say 'The paired Cloud owner may share this device with members using the same ordinary Windows account permissions without another local prompt.' '配对账号所有者可共享设备；成员使用相同普通 Windows 账户权限，无需本机再次确认。'
}
if($mode -ceq 'tray'){
 if($operation -ceq 'INSTALL'){$reopen=ReopenShortcutPath;if(Test-Path -LiteralPath $reopen){ConfirmReopenShortcut $reopen}}
 Say 'The visible notification-area controller starts after this same account signs in (20-second delay), not before sign-in. No UAC/password/rights grant. Use tray Status/Exit.' '同一账户登录 Windows 后，托盘会在 20 秒延迟后自动启动（未登录时不会启动）。不要求 UAC/密码或新增权限；可从托盘查看状态或退出。'
 if($inventory.Kind -in @('old','recover-link')){Say 'The exact old Startup shortcut will be preserved outside Startup as a rollback backup while the exact current-user sign-in task is created; no duplicate.' '旧启动快捷方式会保留到启动目录之外作为回退备份，创建当前用户的登录启动任务，不会重复启动。'}
}elseif($mode -ceq 'boot'){
 if($inventory.Kind -ceq 'boot'){Say 'Existing exact ordinary-account boot task is retained; no task credentials or rights are changed.' '保留当前普通账户的现有开机启动任务，不修改任务密码或权限。'}
 else{Say 'After verified native readiness, Windows asks for necessary OS administrator approval and this genuine standard account password for a least-privilege boot task. No rights grant; actual unattended reboot unverified.' '验证本机连接后，Windows 会要求必要的管理员确认及当前标准账户密码以配置最低权限开机任务。不新增账户权限；尚未验证无人登录重启。'}
}else{Say 'Explicit foreground session only; no startup registration.' '仅在前台运行，不注册自启任务。'}
$repairApproved=$pairConsent -or $operation -cin @('UPGRADE','RECOVER')
if($operation -ceq 'UPGRADE' -or $operation -ceq 'RECOVER'){
 Say "Exact approved upgrade $($old.Version) -> $($approved.Version). Native stopped CAS recovery verifies current binary and private pairing." "确认升级 $($old.Version) → $($approved.Version)。本机停止后会验证现有程序和私人配对。"
 Say 'Existing valid pairing is preserved. If authenticated status confirms revocation, continuing also approves a new local pairing; the owner must approve the new code. Unknown status never removes a credential.' '原有效配对将保留。若服务端验证后确认撤销，继续即同意重新配对，并需所有者批准新配对码。未知状态不会删除凭据。'
}
if($existing -and $mode -ceq 'tray' -and $observedTray -ceq $old.TraySha -and !$old.GracefulStop -and @(ExactInstalledProcesses).Count){throw (L 'The older v0.2.3 tray requires one manual Exit before upgrade. Then rerun this installer; future compatible trays stop automatically after approval. No prompt, download or process stop attempted.' 'v0.2.3 旧托盘需要手动退出一次。请退出后重新运行安装命令；之后兼容版本会在确认后自动停止。本次未询问、下载或停止程序。')}
ConfirmLocalOperation $operation
$stage=$null
try{
 if($operation -ne 'REPAIR' -or ($mode -ceq 'tray' -and -not(Test-Path -LiteralPath $trayExe))){$stage=DownloadPackage}
 if($existing){StopApprovedTrayAfterConsent}
 if($operation -ceq 'INSTALL'){
   $null=FixedPath $prefix
   if(Test-Path -LiteralPath $prefix){throw 'Installation appeared during download; no overwrite.'}
   $artifact=Join-Path $stage 'agent.exe'
   & $artifact install --prefix $prefix --sha256 $approved.AgentSha --relay $approved.Relay --root $cwd --name $name --access-mode os-user --confirm-os-user-access --allow-remote-https
   if($LASTEXITCODE -ne 0){throw (L 'Native installation refused.' '本机安装未通过验证。')}
   VerifyImage $installed $approved.AgentSha $approved.AgentLength
   $null=AssertLocalV3 $launch $expectedName
   $receiptHash=Digest $launch
   & $installed remote --pair-os-user --prefix $prefix
   if($LASTEXITCODE -ne 0){throw (L 'Pairing not completed; verified installation retained.' '配对未完成，已验证的安装保留。')}
   PrivateFile $pairPath 2MB
   if((Digest $launch) -cne $receiptHash){throw 'Receipt changed after pairing.'}
   $pairBefore=Digest $pairPath
   $verified=@(& $installed remote --verify-os-user --prefix $prefix)
   $rc=$LASTEXITCODE;$verified|Write-Output
   if($rc -ne 0 -or $verified -cnotcontains 'Dormant grant verified. Device remains inactive; no tool access was enabled.'){throw 'Dormant grant verification failed; no startup.'}
 }elseif($operation -in @('UPGRADE','RECOVER')){
   AssertStoppedProcesses
   $artifact=Join-Path $stage 'agent.exe'
   & $artifact upgrade --prefix $prefix --sha256 $approved.AgentSha --from-sha256 $observed
   if($LASTEXITCODE -ne 0){throw (L 'Native stopped CAS upgrade refused or incomplete; use same approved installer to recover. No startup was changed.' '本机停止升级未通过或未完成，请使用同一正式安装脚本恢复。未修改自启。')}
 }
 VerifyImage $installed $approved.AgentSha $approved.AgentLength
 $config=AssertLocalV3 $launch $expectedName
 if((SnapshotPair) -cne $pairBefore -or ($priorPolicy -and (PolicySnapshot $config) -cne $priorPolicy)){throw 'Prior pairing or local policy changed; no startup attempted.'}
 $receiptHash=Digest $launch
 $pairStatus=ReadPairingStatus
 if($pairStatus -ceq 'unknown'){throw (L 'Pairing status could not be authenticated; no re-pair or startup attempted.' '无法验证配对状态，未重新配对或启动。')}
 if($pairStatus -cin @('revoked','unpaired')){
   if(!$repairApproved){throw 'Pairing changed to revoked/unpaired after confirmation. Rerun the installer to explicitly approve repair; existing pairing retained.'}
   RepairPairing $pairStatus
   $pairBefore=SnapshotPair
   if($null -eq $pairBefore -or (Digest $launch) -cne $receiptHash){throw 'New local pairing not confirmed; no startup attempted.'}
 }
 elseif($pairConsent){throw 'Pairing state changed since confirmation; no startup attempted.'}
 PrivateFile $pairPath 2MB
 $pairHash=$pairBefore
 # Store language independently using the exact installed native
 # owner-bound preference path. A malformed or inaccessible preference
 # fails closed without touching launch, pairing or OS authorization.
 $localeResult=@(& $installed --set-installer-locale --prefix $prefix --locale $script:chosenLocale)
 if($LASTEXITCODE -ne 0 -or @($localeResult|Where-Object {$_ -ceq 'Verified local installer language preference; pairing and permissions unchanged.'}).Count -ne 1){
   Write-Warning (L 'Language preference could not be saved; the tray will use its verified existing or system language.' '无法保存语言偏好；托盘将使用原已验证的偏好或系统语言。')
 }else{Say 'Local interface language preference saved.' '本机界面语言偏好已保存。'}
 if((Digest $launch) -cne $receiptHash -or (SnapshotPair) -cne $pairBefore){throw 'Local consent or pairing changed during language preference update; no startup attempted.'}
 if($mode -ceq 'tray'){PublishTray $stage $observedTray;PublishReopenShortcut}
 if($mode -ceq 'foreground'){
   $ready=$false;$readyMarker='Verified native OS-user runtime ready (foreground session).'
   & $installed remote --run-os-user --prefix $prefix | ForEach-Object {if($_ -ceq $readyMarker){$ready=$true};Write-Output $_}
   if($LASTEXITCODE -ne 0 -or -not $ready){throw 'Native foreground not confirmed; pairing retained.'}
   return
 }
 AssertStoppedProcesses
 $probe=@(& $installed remote --probe-os-user-ready --prefix $prefix)
 $probeExit=$LASTEXITCODE;$probe|Write-Output
 if($probeExit -ne 0 -or @($probe|Where-Object {$_ -ceq 'Verified native OS-user readiness probe completed and stopped.'}).Count -ne 1){throw (L 'Native readiness-and-stop not confirmed; no startup changed. Close any existing agent and retry.' '未确认本机连接及停止状态，未修改自启。请退出已有客户端后重试。')}
 $null=AssertLocalV3 $launch $expectedName
 PrivateFile $pairPath 2MB
 if((Digest $launch) -cne $receiptHash -or (Digest $pairPath) -cne $pairBefore -or (Digest $installed) -cne $approved.AgentSha){throw 'Approved image or receipt changed after probe.'}
 $now=StartupInventory
 if($now.Kind -cne $inventory.Kind){throw 'Startup configuration changed during preparation; no duplicate task or link.'}
 if($mode -ceq 'tray'){StartTrayTask $now.Kind}
 elseif($now.Kind -ceq 'boot'){DemandStart $now.Task 'boot'}
 elseif($now.Kind -ceq 'none'){StartBoot}
 else{throw 'Unexpected existing startup mode; no new task.'}
}finally{if($stage -and (Test-Path -LiteralPath $stage)){Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction Stop}}
