# Actual v0.2.3 public installed receipt -> v0.3.0 synthetic future package.
# Product startup task registration is real. Hosted synthetic account lacks
# a WTS interactive sign-in, so exact rollback is the expected honest result.
param([Parameter(Mandatory=$true)][string]$Agent,[Parameter(Mandatory=$true)][string]$Tray,[switch]$LegacyAclV030,[switch]$LegacyLaunchAlreadyPrivate)
$ErrorActionPreference='Stop'
if(!$env:GITHUB_ACTIONS -or !$env:RUNNER_TEMP){throw 'Disposable hosted Windows runner required'}
$utf8=[Text.UTF8Encoding]::new($false)
$nonce=[Guid]::NewGuid().ToString('N')
$base=Join-Path "$env:SystemDrive\" ('aic-next-install-'+$nonce)
$user='aic'+$nonce.Substring(0,12)
$sid=$null;$account=$null;$worker=$null;$mock=$null;$failure=$null
function Assert([bool]$ok,[string]$label){if(!$ok){throw $label};Write-Output ('PASS '+$label)}
function Digest([string]$path){return (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()}
function WaitPath([string]$path,[int]$seconds){$end=[DateTime]::UtcNow.AddSeconds($seconds);do{if(Test-Path -LiteralPath $path){return};Start-Sleep -Milliseconds 100}while([DateTime]::UtcNow -lt $end);throw 'Exact synthetic fixture deadline'}
try{
 New-Item -ItemType Directory -Path $base|Out-Null
 $bytes=New-Object byte[] 32;$rng=[Security.Cryptography.RandomNumberGenerator]::Create();try{$rng.GetBytes($bytes)}finally{$rng.Dispose()}
 $pw=ConvertTo-SecureString ([Convert]::ToBase64String($bytes)+'!aA1') -AsPlainText -Force
 $account=New-LocalUser -Name $user -Password $pw -AccountNeverExpires -Description 'Disposable v0.3.0 installer migration fixture'
 $sid=$account.SID.Value
 $users=Get-LocalGroup -SID ([Security.Principal.SecurityIdentifier]::new('S-1-5-32-545'))
 if(-not(Get-LocalGroupMember -Group $users.Name|Where-Object {$_.SID.Value -ceq $sid})){Add-LocalGroupMember -Group $users.Name -Member $account}
 Assert (-not(Get-LocalGroupMember -SID 'S-1-5-32-544'|Where-Object {$_.SID.Value -ceq $sid})) 'exact ordinary fixture account'
 $credential=[Management.Automation.PSCredential]::new("$env:COMPUTERNAME\$user",$pw);$pw=$null
 & icacls.exe $base /grant "*$($sid):(OI)(CI)M"|Out-Null
 if($LASTEXITCODE -ne 0){throw 'Fixture ordinary directory ACL failed'}
 # Real immutable previous public archive bytes, no earlier source guess.
 $oldVersion=if($LegacyAclV030){'v0.3.0'}else{'v0.2.3'}
 $oldAgentHash=if($LegacyAclV030){'0a8e856ac8ebbd36e6b1a60016abf42be1133b2ffb378eb595ce81c6226024f4'}else{'807b4f28cd5abd3de4faaaa6999f7b455c3530c252cdfcea06a0d3cd0f097a5a'}
 $oldTrayHash=if($LegacyAclV030){'0d02ec7fd437e9a59c80133eea7fcc03c1e172d7f31d5fe36464afdcda71779e'}else{'7e619554a26e3f704b2bd0c66d23b12f6c3ddd7b07800496f47ac0a046a4c0ee'}
 $oldZipHash=if($LegacyAclV030){'895596a4851dae4976f5dc1ad4105a05d6db28378c1534bd7937a09dc4d8b34f'}else{'8fd71a03db05460ed27e6410726a07d50791dd7b2e0a3aa8699f310a9277f72c'}
 $oldZipLength=if($LegacyAclV030){6710594}else{4988082}
 $oldAgentLength=if($LegacyAclV030){11830784}else{11065856}
 $oldTrayLength=if($LegacyAclV030){4269056}else{941056}
 $oldZip=Join-Path $base 'old.zip'
 Invoke-WebRequest -Uri ('https://github.com/hctty27/ai-commander/releases/download/'+$oldVersion+'/ai-commander-'+$oldVersion+'-windows-x64-agent.zip') -UseBasicParsing -OutFile $oldZip -TimeoutSec 120 -MaximumRedirection 5
 Assert ((Get-Item -LiteralPath $oldZip).Length -eq $oldZipLength -and (Digest $oldZip) -ceq $oldZipHash) ('actual immutable public '+$oldVersion+' archive checksum')
 Add-Type -AssemblyName System.IO.Compression.FileSystem
 $archive=[IO.Compression.ZipFile]::OpenRead($oldZip)
 try{
   $entry=@($archive.Entries|Where-Object {$_.FullName -ceq 'agent.exe'})
   Assert ($entry.Count -eq 1 -and $entry[0].Length -eq $oldAgentLength) 'exact public old agent archive member'
   [IO.Compression.ZipFileExtensions]::ExtractToFile($entry[0],(Join-Path $base 'old-agent.exe'),$false)
   $entry=@($archive.Entries|Where-Object {$_.FullName -ceq 'agent-tray.exe'})
   Assert ($entry.Count -eq 1 -and $entry[0].Length -eq $oldTrayLength) 'exact public old tray archive member'
   [IO.Compression.ZipFileExtensions]::ExtractToFile($entry[0],(Join-Path $base 'old-tray.exe'),$false)
 }finally{$archive.Dispose()}
 Assert ((Digest (Join-Path $base 'old-agent.exe')) -ceq $oldAgentHash) 'exact released old agent digest'
 Assert ((Digest (Join-Path $base 'old-tray.exe')) -ceq $oldTrayHash) 'exact public prior tray bytes'
 $pkg=Join-Path $base 'package';New-Item -ItemType Directory -Path $pkg|Out-Null
 Copy-Item -LiteralPath (Resolve-Path $Agent).Path -Destination (Join-Path $pkg 'agent.exe')
 Copy-Item -LiteralPath (Resolve-Path $Tray).Path -Destination (Join-Path $pkg 'agent-tray.exe')
 foreach($leaf in @('windows-boot-task.ps1','windows-os-user-boot-task.ps1')){Copy-Item -LiteralPath (Resolve-Path ('scripts/'+$leaf)).Path -Destination (Join-Path $pkg $leaf)}
 foreach($leaf in @('windows-device-install.md','LICENSE','PREVIEW-NOTES.md')){[IO.File]::WriteAllText((Join-Path $pkg $leaf),'SYNTHETIC NOT RELEASE',$utf8)}
 $source=(git rev-parse HEAD).Trim()
 [IO.File]::WriteAllLines((Join-Path $pkg 'BUILD-INFO.txt'),@("source_commit=$source",'windows_unattended_reboot_verified=false'),$utf8)
 [IO.File]::WriteAllLines((Join-Path $pkg 'SHA256SUMS'),@(Get-ChildItem -LiteralPath $pkg -File|Sort-Object Name|ForEach-Object {(Digest $_.FullName)+' *'+$_.Name}),$utf8)
 $zip=Join-Path $base 'target.zip';[IO.Compression.ZipFile]::CreateFromDirectory($pkg,$zip)
 $agentHash=Digest (Join-Path $pkg 'agent.exe');$trayHash=Digest (Join-Path $pkg 'agent-tray.exe')
 Assert ($agentHash -cne $oldAgentHash) 'actual different future native artifact'
 $mockDir=Join-Path $base 'mock';New-Item -ItemType Directory -Path $mockDir|Out-Null
 $mockSource=(Resolve-Path 'tests/windows_os_user_repair_installer_mock.py').Path
 $mock=Start-Process -FilePath (Get-Command python).Source -ArgumentList @('-u',('"{0}"' -f $mockSource),('"{0}"' -f $mockDir)) -PassThru -RedirectStandardOutput (Join-Path $base 'mock.out') -RedirectStandardError (Join-Path $base 'mock.err')
 $null=$mock.Handle;WaitPath (Join-Path $mockDir 'ready.json') 20
 $ready=Get-Content -LiteralPath (Join-Path $mockDir 'ready.json') -Raw|ConvertFrom-Json;$origin=([Uri]$ready.origin).GetLeftPart([UriPartial]::Authority)
 Assert ($origin -cmatch '^http://127\.0\.0\.1:[0-9]+$') 'exact synthetic loopback only'
 $approved=Join-Path $base 'approved.ps1'
 if($LegacyAclV030){
   & python tests/render_windows_acl_fixture.py $zip $pkg $source $origin $approved
   if($LASTEXITCODE -ne 0){throw 'Generated future legacy ACL installer failed'}
 }else{
 $raw=[IO.File]::ReadAllText((Resolve-Path 'scripts/install-remote-windows-v0.3.0-candidate.ps1').Path)
 # Unmodified candidate refuses before even touching token/prefix or prompts.
 $gated=$false;try{& ([scriptblock]::Create($raw)) -Locale en}catch{$gated=$_.Exception.Message -ceq 'No independently approved Windows package; no prompt, download, installation or startup attempted.'}
 Assert $gated 'exact unreleased candidate gate before any operation'
 $row=@'
@{Version='v0.3.0';Source='__SOURCE__';PackageUrl='https://github.com/hctty27/ai-commander/releases/download/v0.3.0/ai-commander-v0.3.0-windows-x64-agent.zip';ArchiveLength=__ALEN__;ArchiveSha='__ARCHIVE__';AgentLength=__ELEN__;AgentSha='__AGENT__';TrayLength=__TLEN__;TraySha='__TRAY__';OsUserBootHelperSha='__HELPER__';Relay='__RELAY__';ActiveForeground=$true;TrayLifecycle=$true;BootLifecycle=$true;OsUserUpgrade=$true;PairRepair=$true;GracefulStop=$true}
'@
 $row=$row.Replace('__SOURCE__',$source).Replace('__ALEN__',[string](Get-Item -LiteralPath $zip).Length).Replace('__ARCHIVE__',(Digest $zip)).Replace('__ELEN__',[string](Get-Item -LiteralPath (Join-Path $pkg 'agent.exe')).Length).Replace('__AGENT__',$agentHash).Replace('__TLEN__',[string](Get-Item -LiteralPath (Join-Path $pkg 'agent-tray.exe')).Length).Replace('__TRAY__',$trayHash).Replace('__HELPER__',(Digest (Join-Path $pkg 'windows-os-user-boot-task.ps1'))).Replace('__RELAY__',$origin)
 $https='$relayUri.Scheme -cne ''https'''
 foreach($mark in @('$approved = $null',$https)){Assert (([regex]::Matches($raw,[regex]::Escape($mark))).Count -eq 1) 'exact fixture-only substitution mark'}
 $script=$raw.Replace('$approved = $null',('$approved = '+$row)).Replace($https,'$relayUri.Scheme -cne ''http'' -or $relayUri.Host -cne ''127.0.0.1''')
 [IO.File]::WriteAllText($approved,$script,[Text.UTF8Encoding]::new($true))
 }
 $tokens=$null;$errors=$null;[Management.Automation.Language.Parser]::ParseFile($approved,[ref]$tokens,[ref]$errors)|Out-Null
 Assert ($errors.Count -eq 0) 'exact future synthetic pinned script parses under PS5'
 $body=@'
$ErrorActionPreference='Stop'
$base='__BASE__';$sid='__SID__';$origin='__ORIGIN__';$newHash='__NEWHASH__';$trayHash='__TRAYHASH__';$legacyFixture=__LEGACY__;$legacyLaunchAlreadyPrivate=__PRIVATE_LAUNCH__
$id=[Security.Principal.WindowsIdentity]::GetCurrent()
$p=[Security.Principal.WindowsPrincipal]::new($id)
if($id.User.Value -cne $sid -or $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Unexpected ordinary token'}
function Assert([bool]$ok,[string]$label){if(!$ok){throw $label};Write-Output ('PASS '+$label)}
function Digest([string]$file){
 $h=[Security.Cryptography.SHA256]::Create()
 try{$s=[IO.File]::Open($file,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read);try{return [BitConverter]::ToString($h.ComputeHash($s)).Replace('-','').ToLowerInvariant()}finally{$s.Dispose()}}finally{$h.Dispose()}
}
$cwd=[Environment]::GetFolderPath('UserProfile')
$local=[Environment]::GetFolderPath('LocalApplicationData')
$startup=[Environment]::GetFolderPath('Startup','DoNotVerify')
if(!$cwd -or !$local -or !$startup -or -not $startup.StartsWith($cwd+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'Actual ordinary profile known folders unavailable'}
if(-not(Test-Path -LiteralPath $startup)){New-Item -ItemType Directory -Path $startup -Force|Out-Null}
$prefix=Join-Path $local 'ai-commander';$installed=Join-Path $prefix 'agent.exe';$pair=Join-Path $prefix 'os-user-pair.json';$launch=Join-Path $prefix 'launch.json'
$canonical='\\?\'+$prefix
$h=[Security.Cryptography.SHA256]::Create();try{$taskId=[BitConverter]::ToString($h.ComputeHash([Text.Encoding]::UTF8.GetBytes($sid+'|'+$canonical))).Replace('-','').Substring(0,24)}finally{$h.Dispose()}
$taskName='AI-Commander-Boot-'+$taskId
$linkPath=Join-Path $startup ('AI-Commander-Startup-'+$taskId+'.lnk')
$backup=Join-Path $local ('AI-Commander-Startup-Backup-'+$taskId+'.lnk')
$svc=New-Object -ComObject Schedule.Service;$svc.Connect();$folder=$svc.GetFolder('\')
function ExactTask{try{return $folder.GetTask($taskName)}catch{if($_.Exception.HResult -ne -2147024894){throw};return $null}}
$oldHash='__OLDAGENT__'
$global:Prompts=0;$global:Downloads=0;$global:Answers=@()
function Read-Host{param([string]$Prompt);$global:Prompts++;if(!$global:Answers.Count){throw 'Unexpected local confirmation prompt'};$answer=$global:Answers[0];$global:Answers=@($global:Answers|Select-Object -Skip 1);return $answer}
function Invoke-WebRequest{
 param([string]$Uri,[switch]$UseBasicParsing,[string]$OutFile,[int]$TimeoutSec,[int]$MaximumRedirection)
 $expectedUrl=if($legacyFixture){'https://ai-commander.hcsi.cc/install/v0.3.4/packages/ai-commander-v0.3.4-windows-x64-agent.zip'}else{'https://github.com/hctty27/ai-commander/releases/download/v0.3.0/ai-commander-v0.3.0-windows-x64-agent.zip'}
 if($Uri -cne $expectedUrl -or !$UseBasicParsing -or $TimeoutSec -ne 120 -or $MaximumRedirection -ne 5 -or (Test-Path -LiteralPath $OutFile)){throw 'Unexpected fixture package request'}
 $global:Downloads++;Copy-Item -LiteralPath (Join-Path $base 'target.zip') -Destination $OutFile
}
$programs=[Environment]::GetFolderPath('Programs','DoNotVerify')
if(!$programs -or -not $programs.StartsWith($cwd+'\',[StringComparison]::OrdinalIgnoreCase) -or $programs -ieq $startup){throw 'Actual ordinary Programs known folder unavailable'}
if(-not(Test-Path -LiteralPath $programs)){New-Item -ItemType Directory -Path $programs -Force|Out-Null}
$reopen=Join-Path $programs 'AI Commander.lnk'
$trayExe=Join-Path $prefix 'agent-tray.exe';$trayArgs='--prefix "'+$prefix+'"'
$oldTrayHash='__OLDTRAY__'
$taskXml=$null;$taskAcl=$null;$reopenHash=$null
function TaskPreserved {
 $task=ExactTask
 return ($task -and $task.State -notin @(2,4) -and $task.Xml -ceq $taskXml -and $task.GetSecurityDescriptor(5) -ceq $taskAcl)
}
try{
 Assert (-not(Test-Path -LiteralPath $prefix) -and -not(Test-Path -LiteralPath $linkPath) -and -not(ExactTask)) 'fresh exact disposable prefix and startup absent'
 & (Join-Path $base 'old-agent.exe') install --prefix $prefix --sha256 $oldHash --relay $origin --root $cwd --name good --access-mode os-user --confirm-os-user-access --allow-remote-https
 if($LASTEXITCODE -ne 0){throw 'Actual public old image install refused'}
 & $installed remote --pair-os-user --prefix $prefix
 if($LASTEXITCODE -ne 0){throw 'Actual public old image pairing refused'}
 & $installed remote --verify-os-user --prefix $prefix
 if($LASTEXITCODE -ne 0){throw 'Actual public old image dormant verify refused'}
 $oldLaunch=Digest $launch;$pairHash=Digest $pair
 $prior=Get-Content -LiteralPath $launch -Raw|ConvertFrom-Json
 $receipt=($prior.os_user_grant|ConvertTo-Json -Depth 6 -Compress)
 # Actual prior v0.2.3 native tray publication with current ordinary owner.
 $sourceTray=Join-Path $local ('aic-synthetic-old-tray-'+[Guid]::NewGuid().ToString('N')+'.exe')
 [IO.File]::Copy((Join-Path $base 'old-tray.exe'),$sourceTray,$false)
 try{
   & (Join-Path $base 'old-agent.exe') upgrade-tray --prefix $prefix --tray-source $sourceTray --sha256 $oldTrayHash --from-sha256 absent
   if($LASTEXITCODE -ne 0){throw 'Prior native tray publication refused'}
 }finally{[IO.File]::Delete($sourceTray)}
 Assert ((Digest $trayExe) -ceq $oldTrayHash) 'actual prior released installed tray bytes'
 $wsh=New-Object -ComObject WScript.Shell
 $d=$svc.NewTask(0)
 $d.RegistrationInfo.Description='AI Commander visible same-account tray, interactive sign-in'
 $d.Principal.UserId=$sid;$d.Principal.LogonType=3;$d.Principal.RunLevel=0
 $d.Settings.Enabled=$true;$d.Settings.AllowDemandStart=$true;$d.Settings.ExecutionTimeLimit='PT0S'
 $d.Settings.MultipleInstances=2;$d.Settings.DisallowStartIfOnBatteries=$false;$d.Settings.StopIfGoingOnBatteries=$false;$d.Settings.StartWhenAvailable=$false
 $trigger=$d.Triggers.Create(9);$trigger.UserId=$sid;$trigger.Delay='PT20S';$trigger.Enabled=$true
 $exec=$d.Actions.Create(0);$exec.Path=$canonical+'\agent-tray.exe';$exec.Arguments=$trayArgs;$exec.WorkingDirectory=$canonical
 $sddl="O:$($sid)D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;$sid)"
 $task=$folder.RegisterTaskDefinition($taskName,$d,18,$id.Name,$null,3,$sddl)
 $taskXml=$task.Xml;$taskAcl=$task.GetSecurityDescriptor(5)
 Assert (TaskPreserved) 'actual prior stopped ordinary sign-in task exact definition and ACL'
 # Existing v0.2.3 exact user-owned Start menu link must remain unchanged.
 $lnk=$wsh.CreateShortcut($reopen);$lnk.TargetPath=$trayExe;$lnk.Arguments=$trayArgs;$lnk.WorkingDirectory=$prefix;$lnk.WindowStyle=1;$lnk.Description='AI Commander - open visible tray controller';$lnk.Save()
 $reopenHash=Digest $reopen
 $ready=Get-Content -LiteralPath (Join-Path $base 'mock\ready.json') -Raw|ConvertFrom-Json
 $originalPair=Get-Content -LiteralPath $pair -Raw|ConvertFrom-Json
 Assert ($originalPair.device_id -ceq $ready.old_id) 'exact old actual pair identity'
 if(!$legacyFixture){
   [IO.File]::WriteAllText((Join-Path $base ('mock\owner-revoke-'+$ready.old_id)),'owner deliberately revoked')
 }else{
   # Reproduce the exact old default token/profile DACL on the three files
   # restored by old web-update rollback. Real current ordinary SID and logon
   # SID; fixed profile permissions, no arbitrary principals on positive case.
   $owner=[Security.Principal.SecurityIdentifier]::new($sid)
   $logon=@($id.Groups|Where-Object {$_.Value -match '^S-1-5-5-[0-9]+-[0-9]+$'})
   # Noninteractive hosted tokens may omit their logon SID from Groups.
   # An old rollback file can likewise contain a different previous-session
   # logon SID. Represent that exact read-only ACE with a synthetic SID.
   $priorLogon=if($logon.Count -eq 1){$logon[0]}else{[Security.Principal.SecurityIdentifier]::new('S-1-5-5-1234567-3456789012')}
   Assert ($priorLogon.Value -match '^S-1-5-5-[0-9]+-[0-9]+$') 'ordinary or synthetic previous-session logon SID available'
   function Dacl([string]$path){([IO.File]::GetAccessControl($path)).GetSecurityDescriptorSddlForm([Security.AccessControl.AccessControlSections]::Access)}
   function SetLegacyAcl([string]$path,[bool]$foreign=$false){
     $acl=[Security.AccessControl.FileSecurity]::new();$acl.SetOwner($owner)
     $acl.SetAccessRuleProtection($false,$false)
     $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($owner,[Security.AccessControl.FileSystemRights]0x1f01ff,'Allow'))
     $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new('S-1-5-18'),[Security.AccessControl.FileSystemRights]0x1f01ff,'Allow'))
     $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($priorLogon,[Security.AccessControl.FileSystemRights]0x1200a9,'Allow'))
     if($foreign){$acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new('S-1-1-0'),[Security.AccessControl.FileSystemRights]0x12019f,'Allow'))}
     # The old updater wrote verified bytes into a new unprotected file
     # and then replaced the old file. Reproduce that disk transition,
     # rather than asking the strict old file for WRITE_OWNER/permissions.
     $temporary=Join-Path $prefix ('synthetic-legacy-'+[Guid]::NewGuid().ToString('N')+'.tmp')
     $bytes=[IO.File]::ReadAllBytes($path)
     $stream=[IO.FileStream]::new($temporary,[IO.FileMode]::CreateNew,[Security.AccessControl.FileSystemRights]0x1f01ff,[IO.FileShare]::Read,4096,[IO.FileOptions]::None,$acl)
     try{$stream.Write($bytes,0,$bytes.Length);$stream.Flush($true)}finally{$stream.Dispose()}
     $created=[IO.File]::GetAccessControl($temporary)
     Assert (!$created.AreAccessRulesProtected -and $created.GetOwner([Security.Principal.SecurityIdentifier]).Value -ceq $sid) 'fixture temporary has unprotected current-owner DACL'
     Assert ((Digest $temporary) -ceq (Digest $path)) 'fixture temporary is byte-identical old artifact'
     [IO.File]::Delete($path);[IO.File]::Move($temporary,$path)
   }
   function StrictAcl([string]$path,[int]$mask){
     $acl=[IO.File]::GetAccessControl($path);$rules=@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
     return ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -ceq $sid -and $acl.AreAccessRulesProtected -and $rules.Count -eq 1 -and $rules[0].IdentityReference.Value -ceq $sid -and $rules[0].AccessControlType -eq 'Allow' -and !$rules[0].IsInherited -and [int]$rules[0].FileSystemRights -eq $mask)
   }
   foreach($path in @($launch,$installed,$trayExe)){SetLegacyAcl $path;Assert (-not (Get-Acl -LiteralPath $path).AreAccessRulesProtected) ('legacy unprotected DACL '+[IO.Path]::GetFileName($path))}
   $preAcl=@{};foreach($path in @($launch,$installed,$trayExe,$pair)){$preAcl[$path]=Dacl $path}
   function AssertPreserved([string]$label){
     Assert ((Digest $launch) -ceq $oldLaunch -and (Digest $installed) -ceq $oldHash -and (Digest $trayExe) -ceq $oldTrayHash -and (Digest $pair) -ceq $pairHash) ($label+' exact bytes and pairing')
     foreach($path in @($launch,$installed,$trayExe,$pair)){Assert ((Dacl $path) -ceq $preAcl[$path]) ($label+' exact DACL '+[IO.Path]::GetFileName($path))}
   }
   function FailedNativeRepair([string]$launchSha,[string]$marker,[string]$pairSha=$pairHash){
     $nativeArgs=@('upgrade','--prefix',('"'+$prefix+'"'),'--sha256',$newHash,'--from-sha256',$oldHash,'--repair-legacy-launch-sha256',$launchSha,'--repair-legacy-pair-sha256',$pairSha,'--repair-legacy-tray-sha256',$oldTrayHash)
     $out=Join-Path $base 'negative.out';$err=Join-Path $base 'negative.err'
     $p=Start-Process -FilePath (Join-Path $base 'package\agent.exe') -ArgumentList $nativeArgs -RedirectStandardOutput $out -RedirectStandardError $err -PassThru
     $null=$p.Handle
     if(!$p.WaitForExit(20000)){throw 'legacy repair negative deadline'}
     $p.WaitForExit();$code=$p.ExitCode;$p.Dispose()
     $diagnostic=(Get-Content -LiteralPath $err -Raw)+(Get-Content -LiteralPath $out -Raw)
     if($code -eq 0 -or !$diagnostic.Contains($marker)){Write-Output ('NEGATIVE_MIGRATION_DIAGNOSTIC '+$diagnostic)}
     Assert ($code -ne 0 -and $diagnostic.Contains($marker)) ('native migration rejected '+$marker)
   }
   FailedNativeRepair ('0'*64) 'legacy launch differs from confirmed receipt';AssertPreserved 'wrong confirmed digest'
   FailedNativeRepair $oldLaunch 'legacy pairing differs from confirmed receipt' ('0'*64);AssertPreserved 'wrong confirmed pairing digest'
   $hard=Join-Path $prefix 'fixture-launch-hardlink'
   New-Item -ItemType HardLink -Path $hard -Target $launch|Out-Null
   try{FailedNativeRepair $oldLaunch 'single-link regular disk file';AssertPreserved 'hardlink refusal'}finally{[IO.File]::Delete($hard)}
   $held=[IO.File]::Open($launch,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::ReadWrite)
   try{$held.Lock(2MB+1,1);FailedNativeRepair $oldLaunch 'legacy ACL repair requires a stopped device';AssertPreserved 'active exact runtime range lock'}finally{$held.Dispose()}

   SetLegacyAcl $installed $true;$preAcl[$installed]=Dacl $installed
   FailedNativeRepair $oldLaunch 'unexpected legacy ACL entry count';AssertPreserved 'extra non-owner writer'
   SetLegacyAcl $installed;$preAcl[$installed]=Dacl $installed
   # Existing strict upgrade without migration remains strict.
   $nativeArgs=@('upgrade','--prefix',('"'+$prefix+'"'),'--sha256',$newHash,'--from-sha256',$oldHash)
   $p=Start-Process -FilePath (Join-Path $base 'package\agent.exe') -ArgumentList $nativeArgs -RedirectStandardOutput (Join-Path $base 'strict.out') -RedirectStandardError (Join-Path $base 'strict.err') -PassThru
   $null=$p.Handle
   if(!$p.WaitForExit(20000)){throw 'strict upgrade negative deadline'}
   $p.WaitForExit();Assert ($p.ExitCode -ne 0) 'normal native upgrade still refuses unprotected launch';$p.Dispose();AssertPreserved 'normal upgrade refusal'
 }

 $localePath=Join-Path $prefix 'tray-locale.txt'
 Assert (-not(Test-Path -LiteralPath $localePath)) 'actual prior package has no saved locale'
 $global:Answers=@('n');$cancelled=$false
 try{& (Join-Path $base 'approved.ps1') -LoginStartup -Locale en}catch{$cancelled=$_.Exception.Message -eq 'Cancelled; no installation, upgrade, stop or startup change.'}
 Assert ($cancelled -and $global:Prompts -eq 1 -and $global:Downloads -eq 0 -and (Digest $installed) -ceq $oldHash -and (Digest $pair) -ceq $pairHash -and (Digest $launch) -ceq $oldLaunch -and (Digest $trayExe) -ceq $oldTrayHash -and (TaskPreserved) -and (Digest $reopen) -ceq $reopenHash -and -not(Test-Path -LiteralPath $localePath)) 'one n cancellation before package, stop or language preference preserves actual old pair and startup'
 if($legacyFixture){
   AssertPreserved 'one n no mutation'
   if($legacyLaunchAlreadyPrivate){
     $acl=Get-Acl -LiteralPath $launch
     $acl.SetAccessRuleProtection($true,$false)
     foreach($rule in @($acl.Access)){$acl.RemoveAccessRuleSpecific($rule)}
     $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($owner,[Security.AccessControl.FileSystemRights]0x13019f,'Allow'))
     Set-Acl -LiteralPath $launch -AclObject $acl
     Assert ((StrictAcl $launch 0x13019f) -and (Digest $launch) -ceq $oldLaunch -and !(StrictAcl $installed 0x1301bf) -and !(StrictAcl $trayExe 0x1301bf)) 'actual partial legacy repair variant: launch private, both images remain unprotected'
   }
 }
 $global:Answers=@('y');$failed=''
 try{& (Join-Path $base 'approved.ps1') -LoginStartup -Locale zh}catch{$failed=$_.Exception.Message;Write-Output ('ACTUAL_DEMAND_RESULT '+$failed)}
 Assert ($global:Prompts -eq 2 -and $global:Downloads -eq 1 -and $global:Answers.Count -eq 0) 'one explicit local y authorizes exact upgrade, no second prompt'
 Assert ([IO.File]::ReadAllText($localePath) -ceq ('zh'+[char]10)) 'actual user selected Chinese language persisted separately'
 $localeHash=Digest $localePath;$localeTime=[IO.File]::GetLastWriteTimeUtc($localePath)
 $acl=[IO.File]::GetAccessControl($localePath);$rules=@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
 Assert ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -ceq $sid -and $acl.AreAccessRulesProtected -and $rules.Count -eq 1 -and $rules[0].IdentityReference.Value -ceq $sid -and !$rules[0].IsInherited -and [int]$rules[0].FileSystemRights -eq 0x13019f) 'exact locale owner private ACL'
 $newPair=Get-Content -LiteralPath $pair -Raw|ConvertFrom-Json;$newPairHash=Digest $pair
 if($legacyFixture){
   Assert ((Digest $installed) -ceq $newHash -and $newPair.device_id -ceq $ready.old_id -and $newPairHash -ceq $pairHash -and (Digest $trayExe) -ceq $trayHash) 'actual valid old pairing untouched, exact new agent and tray'
   Assert ((StrictAcl $launch 0x13019f) -and (StrictAcl $installed 0x1301bf) -and (StrictAcl $trayExe 0x1301bf) -and (StrictAcl $pair 0x13019f)) 'exact protected private permissions restored without credential reset'
 }else{
   Assert ((Digest $installed) -ceq $newHash -and $newPair.device_id -ceq $ready.new_id -and $newPairHash -cne $pairHash -and (Digest $trayExe) -ceq $trayHash) 'actual revoked old pair repaired to distinct ID and exact new tray'
 }

 $webPath=Join-Path $prefix 'web-update-consent'
 Assert (-not(Test-Path -LiteralPath $webPath)) 'default-on web updates need no consent file'
 $result=@(& $installed remote --web-update-status --prefix $prefix)
 Assert ($LASTEXITCODE -eq 0 -and $result -ccontains 'Web updates: enabled.') 'separate process observes default-on web updates'
 $result=@(& $installed remote --allow-web-updates --prefix $prefix)
 Assert ($LASTEXITCODE -eq 0 -and $result -ccontains 'Web updates: enabled.') 'explicit pairing-bound record can still be written'
 $webHash=Digest $webPath
 Assert (([IO.File]::ReadAllText($webPath) -cmatch '^v1 [0-9a-f]{64}\n\z')) 'explicit allow saved a pairing-bound decision'
 $webAcl=[IO.File]::GetAccessControl($webPath)
 Assert ($webAcl.GetSecurityDescriptorSddlForm([Security.AccessControl.AccessControlSections]::Access) -ceq $acl.GetSecurityDescriptorSddlForm([Security.AccessControl.AccessControlSections]::Access) -and $webAcl.GetOwner([Security.Principal.SecurityIdentifier]).Value -ceq $sid) 'permission has the same private ACL and owner as the native language preference'
 $decisionTime=[IO.File]::GetLastWriteTimeUtc($webPath)
 $result=@(& $installed remote --allow-web-updates --prefix $prefix)
 Assert ($LASTEXITCODE -eq 0 -and $result -ccontains 'Web updates: enabled.' -and [IO.File]::GetLastWriteTimeUtc($webPath) -eq $decisionTime) 'duplicate approval is a no-op'
 $now=Get-Content -LiteralPath $launch -Raw|ConvertFrom-Json
 Assert ($now.sha256 -ceq $newHash -and ($now.os_user_grant|ConvertTo-Json -Depth 6 -Compress) -ceq $receipt -and $now.name -ceq $prior.name -and $now.relay -ceq $prior.relay -and $now.root -ceq $prior.root) 'exact local consent/device name retained'
 Assert ($failed -match '^(Exact startup task did not remain running|Scheduler demand-start rejected)' -and (TaskPreserved) -and -not(Test-Path -LiteralPath $linkPath) -and -not(Test-Path -LiteralPath $backup)) 'actual existing no-WTS startup task retained exact XML and ACL'
 Assert ((Digest $reopen) -ceq $reopenHash) 'exact existing user-owned Start menu link unchanged'
 $global:Answers=@();$out=@(& (Join-Path $base 'approved.ps1') 6>&1)
 Assert (($out|Out-String).Contains('配对有效，没有更改') -and $global:Prompts -eq 2 -and $global:Downloads -eq 1 -and (Digest $pair) -ceq $newPairHash -and (Digest $localePath) -ceq $localeHash -and (TaskPreserved)) 'neutral same-version valid pair uses saved Chinese preference and no mutation'
 $out=@(& (Join-Path $base 'approved.ps1') -Locale en 6>&1)
 Assert (($out|Out-String) -match 'Pairing is valid; nothing changed' -and $global:Prompts -eq 2 -and $global:Downloads -eq 1 -and (Digest $localePath) -ceq $localeHash) 'explicit English locale applies displayed no-op without silently rewriting stored preference'
 [IO.File]::WriteAllText((Join-Path $base 'mock\status-fault'),'unknown')
 $out=@(& (Join-Path $base 'approved.ps1') 6>&1)
 Assert (($out|Out-String).Contains('配对状态暂无法确认，没有更改') -and $global:Prompts -eq 2 -and $global:Downloads -eq 1 -and (Digest $pair) -ceq $newPairHash -and (Digest $localePath) -ceq $localeHash -and (TaskPreserved)) 'same-version unknown status never prompts repair or mutates anything'
 Remove-Item -LiteralPath (Join-Path $base 'mock\status-fault')
 [IO.File]::WriteAllText((Join-Path $base ('mock\owner-revoke-'+$newPair.device_id)),'owner deliberately revoked again')
 $global:Answers=@('N');$cancelled=$false
 try{& (Join-Path $base 'approved.ps1') -LoginStartup -Locale en}catch{$cancelled=$_.Exception.Message -eq 'Cancelled; no installation, upgrade, stop or startup change.'}
 Assert ($cancelled -and $global:Prompts -eq 3 -and $global:Downloads -eq 1 -and (Digest $pair) -ceq $newPairHash -and (Digest $localePath) -ceq $localeHash -and [IO.File]::GetLastWriteTimeUtc($localePath) -eq $localeTime -and (TaskPreserved)) 'same-version authenticated revoked status one local N cancels repair and keeps stored locale, exact pair/startup'
 Assert ((Digest $webPath) -ceq $webHash) 'repeat, status fault and cancellation preserve permission'
 $result=@(& $installed remote --disable-web-updates --prefix $prefix)
 Assert ($LASTEXITCODE -eq 0 -and $result -ccontains 'Web updates: disabled.' -and [IO.File]::ReadAllText($webPath) -ceq "off`n" -and (Digest $pair) -ceq $newPairHash) 'local withdrawal leaves pairing unchanged'
 $result=@(& $installed remote --web-update-status --prefix $prefix)
 Assert ($LASTEXITCODE -eq 0 -and $result -ccontains 'Web updates: disabled.') 'separate process observes withdrawal'
 Write-Output 'PASS actual previous public package upgrade, explicit revoked repair consent, no unknown-state mutation, exact task retained'
}finally{
 if(ExactTask){if(-not(TaskPreserved)){throw 'Unknown or active synthetic task retained; no force mutation'};$folder.DeleteTask($taskName,0)}
 if(Test-Path -LiteralPath $reopen){if(!$reopenHash -or (Digest $reopen) -cne $reopenHash){throw 'Unknown Start menu shortcut retained'};[IO.File]::Delete($reopen)}
 if(Test-Path -LiteralPath $backup){throw 'Exact synthetic rollback backup retained; no broad cleanup'}
 if(Test-Path -LiteralPath $linkPath){throw 'Unexpected Startup shortcut retained; no broad cleanup'}
 if(Test-Path -LiteralPath $prefix){Remove-Item -LiteralPath $prefix -Recurse -Force -ErrorAction Stop}
}
'@
 $legacyValue=if($LegacyAclV030){'$true'}else{'$false'}
 $privateLaunchValue=if($LegacyLaunchAlreadyPrivate){'$true'}else{'$false'}
 $workerPath=Join-Path $base 'worker.ps1'
 [IO.File]::WriteAllText($workerPath,$body.Replace('__BASE__',$base).Replace('__SID__',$sid).Replace('__ORIGIN__',$origin).Replace('__NEWHASH__',$agentHash).Replace('__TRAYHASH__',$trayHash).Replace('__OLDAGENT__',$oldAgentHash).Replace('__OLDTRAY__',$oldTrayHash).Replace('__LEGACY__',$legacyValue).Replace('__PRIVATE_LAUNCH__',$privateLaunchValue),[Text.UTF8Encoding]::new($true))
 $tokens=$null;$errors=$null;[Management.Automation.Language.Parser]::ParseFile($workerPath,[ref]$tokens,[ref]$errors)|Out-Null
 Assert ($errors.Count -eq 0) 'exact disposable worker parses PS5'
 $worker=Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Credential $credential -LoadUserProfile -WorkingDirectory $base -ArgumentList @('-NoProfile','-NonInteractive','-File',('"{0}"' -f $workerPath)) -RedirectStandardOutput (Join-Path $base 'worker.out') -RedirectStandardError (Join-Path $base 'worker.err') -PassThru
 $null=$worker.Handle
 if(!$worker.WaitForExit(180000)){throw 'Actual ordinary installer proof deadline; no force stop'}
 $worker.WaitForExit()
 Get-Content -LiteralPath (Join-Path $base 'worker.out')
 if(Test-Path -LiteralPath (Join-Path $base 'worker.err')){Get-Content -LiteralPath (Join-Path $base 'worker.err')}
 $stats=Get-Content -LiteralPath (Join-Path $mockDir 'stats.json') -Raw|ConvertFrom-Json
 $pairs=if($LegacyAclV030){1}else{2}
 Assert ($worker.ExitCode -eq 0 -and $stats.start -eq $pairs -and $stats.poll -eq (2*$pairs) -and $stats.self_revoke -eq 0 -and @($stats.approved).Count -eq $pairs -and $stats.unexpected -eq 0 -and @($stats.runtime).Count -eq 1 -and $stats.runtime[0].name -ceq 'probe' -and @($stats.runtime[0].frames) -contains 'probe_close') 'exact actual old-to-new pairing counts and one authenticated readiness probe, no extra session'
}catch{$failure=$_.Exception.Message;Write-Output ('FAIL '+$failure)}
finally{
 if($mock -and -not $mock.HasExited){$mock.Kill();[void]$mock.WaitForExit(10000)}
 if($worker -and -not $worker.HasExited){throw 'Exact ordinary worker still active; no force stop/account removal'}
 if($worker){$worker.Dispose()}
 if($account){
   $profile=Get-CimInstance Win32_UserProfile -Filter "SID='$sid'"
   if($profile){if($profile.Loaded -or $profile.Special){$failure='Exact synthetic profile retained; no force unload'}else{$profile|Remove-CimInstance -ErrorAction Stop}}
   Remove-LocalUser -SID ([Security.Principal.SecurityIdentifier]::new($sid)) -ErrorAction Stop
 }
 if(Test-Path -LiteralPath $base){Remove-Item -LiteralPath $base -Recurse -Force -ErrorAction Stop}
}
if($failure){throw $failure}
