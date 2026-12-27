# Actual v0.2.2 public installed receipt -> exact v0.2.3 verified candidate package.
# Product startup task registration is real. Hosted synthetic account lacks
# a WTS interactive sign-in, so exact rollback is the expected honest result.
param([Parameter(Mandatory=$true)][string]$Agent,[Parameter(Mandatory=$true)][string]$Tray,[Parameter(Mandatory=$true)][string]$Package)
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
 $account=New-LocalUser -Name $user -Password $pw -AccountNeverExpires -Description 'Disposable v0.2.3 installer migration fixture'
 $sid=$account.SID.Value
 $users=Get-LocalGroup -SID ([Security.Principal.SecurityIdentifier]::new('S-1-5-32-545'))
 if(-not(Get-LocalGroupMember -Group $users.Name|Where-Object {$_.SID.Value -ceq $sid})){Add-LocalGroupMember -Group $users.Name -Member $account}
 Assert (-not(Get-LocalGroupMember -SID 'S-1-5-32-544'|Where-Object {$_.SID.Value -ceq $sid})) 'exact ordinary fixture account'
 $credential=[Management.Automation.PSCredential]::new("$env:COMPUTERNAME\$user",$pw);$pw=$null
 & icacls.exe $base /grant "*$($sid):(OI)(CI)M"|Out-Null
 if($LASTEXITCODE -ne 0){throw 'Fixture ordinary directory ACL failed'}
 # Real immutable previous public archive bytes, no earlier source guess.
 $oldZip=Join-Path $base 'old.zip'
 Invoke-WebRequest -Uri 'https://github.com/hctty27/ai-commander/releases/download/v0.2.2/ai-commander-v0.2.2-windows-x64-agent.zip' -UseBasicParsing -OutFile $oldZip -TimeoutSec 120 -MaximumRedirection 5
 Assert ((Get-Item -LiteralPath $oldZip).Length -eq 4933777 -and (Digest $oldZip) -ceq '4bfc0dabd173a51a3132161345eb6bd2192978303a616ee96fcb46ccf62f6785') 'actual immutable public v0.2.2 archive checksum'
 Add-Type -AssemblyName System.IO.Compression.FileSystem
 $archive=[IO.Compression.ZipFile]::OpenRead($oldZip)
 try{
   $entry=@($archive.Entries|Where-Object {$_.FullName -ceq 'agent.exe'})
   Assert ($entry.Count -eq 1 -and $entry[0].Length -eq 10930688) 'exact public old agent archive member'
   [IO.Compression.ZipFileExtensions]::ExtractToFile($entry[0],(Join-Path $base 'old-agent.exe'),$false)
   $entry=@($archive.Entries|Where-Object {$_.FullName -ceq 'agent-tray.exe'})
   Assert ($entry.Count -eq 1 -and $entry[0].Length -eq 906752) 'exact public old tray archive member'
   [IO.Compression.ZipFileExtensions]::ExtractToFile($entry[0],(Join-Path $base 'old-tray.exe'),$false)
 }finally{$archive.Dispose()}
 Assert ((Digest (Join-Path $base 'old-agent.exe')) -ceq '3cc20d732b4ffe1550b40b574af0bad9bbb7770d36d10abd6d5a9fa5cb956e48') 'exact released old agent digest'
 Assert ((Digest (Join-Path $base 'old-tray.exe')) -ceq '4d9fc1631765d940f63f261c348ef620b31e7e2f3875fce987c4cf4e64be0c2d') 'exact public prior tray bytes'
 # Actual independently verified artifact candidate. No synthetic re-archive.
 $zip=Join-Path $base 'target.zip'
 Copy-Item -LiteralPath (Resolve-Path -LiteralPath $Package).Path -Destination $zip
 Assert ((Digest $zip) -ceq (Digest (Resolve-Path -LiteralPath $Package).Path)) 'actual exact new package copied without repackaging'
 $pkg=Join-Path $base 'package';New-Item -ItemType Directory -Path $pkg|Out-Null
 $archive=[IO.Compression.ZipFile]::OpenRead($zip)
 try{
   $expected=@('agent.exe','agent-tray.exe','windows-boot-task.ps1','windows-os-user-boot-task.ps1','windows-device-install.md','LICENSE','PREVIEW-NOTES.md','BUILD-INFO.txt','SHA256SUMS')
   Assert ($archive.Entries.Count -eq 9 -and @($archive.Entries|Where-Object {$_.FullName -cnotin $expected}).Count -eq 0 -and @($archive.Entries.FullName|Sort-Object -Unique).Count -eq 9) 'exact actual package members'
   foreach($entry in $archive.Entries){[IO.Compression.ZipFileExtensions]::ExtractToFile($entry,(Join-Path $pkg $entry.FullName),$false)}
 }finally{$archive.Dispose()}
 $source=$env:SOURCE
 Assert ($source -cmatch '^[0-9a-f]{40}$' -and @([IO.File]::ReadAllLines((Join-Path $pkg 'BUILD-INFO.txt'))|Where-Object {$_ -ceq "source_commit=$source"}).Count -eq 1) 'actual packaged source exact'
 Assert ((Digest (Join-Path $pkg 'agent.exe')) -ceq (Digest $Agent) -and (Digest (Join-Path $pkg 'agent-tray.exe')) -ceq (Digest $Tray)) 'actual packaged binaries exact'
 $agentHash=Digest (Join-Path $pkg 'agent.exe');$trayHash=Digest (Join-Path $pkg 'agent-tray.exe')
 Assert ($agentHash -cne '3cc20d732b4ffe1550b40b574af0bad9bbb7770d36d10abd6d5a9fa5cb956e48') 'actual different future native artifact'
 $mockDir=Join-Path $base 'mock';New-Item -ItemType Directory -Path $mockDir|Out-Null
 $mockSource=(Resolve-Path 'tests/windows_os_user_repair_installer_mock.py').Path
 $mock=Start-Process -FilePath (Get-Command python).Source -ArgumentList @('-u',('"{0}"' -f $mockSource),('"{0}"' -f $mockDir)) -PassThru -RedirectStandardOutput (Join-Path $base 'mock.out') -RedirectStandardError (Join-Path $base 'mock.err')
 $null=$mock.Handle;WaitPath (Join-Path $mockDir 'ready.json') 20
 $ready=Get-Content -LiteralPath (Join-Path $mockDir 'ready.json') -Raw|ConvertFrom-Json;$origin=([Uri]$ready.origin).GetLeftPart([UriPartial]::Authority)
 Assert ($origin -cmatch '^http://127\.0\.0\.1:[0-9]+$') 'exact synthetic loopback only'
 $raw=[IO.File]::ReadAllText((Resolve-Path 'scripts/install-remote-windows-v0.2.3-candidate.ps1').Path)
 # Unmodified candidate refuses before even touching token/prefix or prompts.
 $gated=$false;try{& ([scriptblock]::Create($raw))}catch{$gated=$_.Exception.Message -ceq 'No independently approved Windows package; no prompt, download, installation or startup attempted.'}
 Assert $gated 'exact unreleased candidate gate before any operation'
 $row=@'
@{Version='v0.2.3';Source='__SOURCE__';PackageUrl='https://github.com/hctty27/ai-commander/releases/download/v0.2.3/ai-commander-v0.2.3-windows-x64-agent.zip';ArchiveLength=__ALEN__;ArchiveSha='__ARCHIVE__';AgentLength=__ELEN__;AgentSha='__AGENT__';TrayLength=__TLEN__;TraySha='__TRAY__';OsUserBootHelperSha='__HELPER__';Relay='__RELAY__';ActiveForeground=$true;TrayLifecycle=$true;BootLifecycle=$true;OsUserUpgrade=$true;PairRepair=$true}
'@
 $row=$row.Replace('__SOURCE__',$source).Replace('__ALEN__',[string](Get-Item -LiteralPath $zip).Length).Replace('__ARCHIVE__',(Digest $zip)).Replace('__ELEN__',[string](Get-Item -LiteralPath (Join-Path $pkg 'agent.exe')).Length).Replace('__AGENT__',$agentHash).Replace('__TLEN__',[string](Get-Item -LiteralPath (Join-Path $pkg 'agent-tray.exe')).Length).Replace('__TRAY__',$trayHash).Replace('__HELPER__',(Digest (Join-Path $pkg 'windows-os-user-boot-task.ps1'))).Replace('__RELAY__',$origin)
 $https='$relayUri.Scheme -cne ''https'''
 foreach($mark in @('$approved = $null',$https)){Assert (([regex]::Matches($raw,[regex]::Escape($mark))).Count -eq 1) 'exact fixture-only substitution mark'}
 $script=$raw.Replace('$approved = $null',('$approved = '+$row)).Replace($https,'$relayUri.Scheme -cne ''http'' -or $relayUri.Host -cne ''127.0.0.1''')
 $approved=Join-Path $base 'approved.ps1';[IO.File]::WriteAllText($approved,$script,$utf8)
 $tokens=$null;$errors=$null;[Management.Automation.Language.Parser]::ParseFile($approved,[ref]$tokens,[ref]$errors)|Out-Null
 Assert ($errors.Count -eq 0) 'exact future synthetic pinned script parses under PS5'
 $body=@'
$ErrorActionPreference='Stop'
$base='__BASE__';$sid='__SID__';$origin='__ORIGIN__';$newHash='__NEWHASH__';$trayHash='__TRAYHASH__'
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
$oldHash='3cc20d732b4ffe1550b40b574af0bad9bbb7770d36d10abd6d5a9fa5cb956e48'
$global:Prompts=0;$global:Downloads=0;$global:Answers=@()
function Read-Host{param([string]$Prompt);$global:Prompts++;if(!$global:Answers.Count){throw 'Unexpected local confirmation prompt'};$answer=$global:Answers[0];$global:Answers=@($global:Answers|Select-Object -Skip 1);return $answer}
function Invoke-WebRequest{
 param([string]$Uri,[switch]$UseBasicParsing,[string]$OutFile,[int]$TimeoutSec,[int]$MaximumRedirection)
 if($Uri -cne 'https://github.com/hctty27/ai-commander/releases/download/v0.2.3/ai-commander-v0.2.3-windows-x64-agent.zip' -or !$UseBasicParsing -or $TimeoutSec -ne 120 -or $MaximumRedirection -ne 5 -or (Test-Path -LiteralPath $OutFile)){throw 'Unexpected fixture package request'}
 $global:Downloads++;Copy-Item -LiteralPath (Join-Path $base 'target.zip') -Destination $OutFile
}
$programs=[Environment]::GetFolderPath('Programs','DoNotVerify')
if(!$programs -or -not $programs.StartsWith($cwd+'\',[StringComparison]::OrdinalIgnoreCase) -or $programs -ieq $startup){throw 'Actual ordinary Programs known folder unavailable'}
if(-not(Test-Path -LiteralPath $programs)){New-Item -ItemType Directory -Path $programs -Force|Out-Null}
$reopen=Join-Path $programs 'AI Commander.lnk'
$trayExe=Join-Path $prefix 'agent-tray.exe';$trayArgs='--prefix "'+$prefix+'"'
$oldTrayHash='4d9fc1631765d940f63f261c348ef620b31e7e2f3875fce987c4cf4e64be0c2d'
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
 # Actual prior v0.2.2 native tray publication with current ordinary owner.
 $sourceTray=Join-Path $local ('aic-synthetic-old-tray-'+[Guid]::NewGuid().ToString('N')+'.exe')
 [IO.File]::Copy((Join-Path $base 'old-tray.exe'),$sourceTray,$false)
 try{
   & (Join-Path $base 'old-agent.exe') upgrade-tray --prefix $prefix --tray-source $sourceTray --sha256 $oldTrayHash --from-sha256 absent
   if($LASTEXITCODE -ne 0){throw 'Prior native tray publication refused'}
 }finally{[IO.File]::Delete($sourceTray)}
 Assert ((Digest $trayExe) -ceq $oldTrayHash) 'actual v0.2.2 installed tray bytes'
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
 # Existing v0.2.2 exact user-owned Start menu link must remain unchanged.
 $lnk=$wsh.CreateShortcut($reopen);$lnk.TargetPath=$trayExe;$lnk.Arguments=$trayArgs;$lnk.WorkingDirectory=$prefix;$lnk.WindowStyle=1;$lnk.Description='AI Commander - open visible tray controller';$lnk.Save()
 $reopenHash=Digest $reopen
 $ready=Get-Content -LiteralPath (Join-Path $base 'mock\ready.json') -Raw|ConvertFrom-Json
 $originalPair=Get-Content -LiteralPath $pair -Raw|ConvertFrom-Json
 Assert ($originalPair.device_id -ceq $ready.old_id) 'exact old actual pair identity'
 [IO.File]::WriteAllText((Join-Path $base ('mock\owner-revoke-'+$ready.old_id)),'owner deliberately revoked')
 $global:Answers=@('CANCEL');$cancelled=$false
 try{& (Join-Path $base 'approved.ps1') -LoginStartup}catch{$cancelled=$_.Exception.Message -eq 'Cancelled; no installation, upgrade or startup change.'}
 Assert ($cancelled -and $global:Prompts -eq 1 -and $global:Downloads -eq 0 -and (Digest $installed) -ceq $oldHash -and (Digest $pair) -ceq $pairHash -and (Digest $launch) -ceq $oldLaunch -and (Digest $trayExe) -ceq $oldTrayHash -and (TaskPreserved) -and (Digest $reopen) -ceq $reopenHash) 'cancel exact old upgrade retains revoked pair and startup'
 $global:Answers=@('UPGRADE','CANCEL');$cancelled=$false
 try{& (Join-Path $base 'approved.ps1') -LoginStartup}catch{$cancelled=$_.Exception.Message -match 'Pairing repair cancelled'}
 Assert ($cancelled -and $global:Prompts -eq 3 -and $global:Downloads -eq 1 -and (Digest $installed) -ceq $newHash -and (Digest $pair) -ceq $pairHash -and (Digest $trayExe) -ceq $oldTrayHash -and (TaskPreserved) -and (Digest $reopen) -ceq $reopenHash) 'cancel separate authenticated revoked re-pair after actual native upgrade retains old receipt and task'
 $global:Answers=@('RECOVER','REPAIR');$failed=''
 try{& (Join-Path $base 'approved.ps1') -LoginStartup}catch{$failed=$_.Exception.Message;Write-Output ('ACTUAL_DEMAND_RESULT '+$failed)}
 Assert ($global:Prompts -eq 5 -and $global:Downloads -eq 2) 'explicit same-target recovery plus separate local REPAIR confirmation'
 $newPair=Get-Content -LiteralPath $pair -Raw|ConvertFrom-Json;$newPairHash=Digest $pair
 Assert ((Digest $installed) -ceq $newHash -and $newPair.device_id -ceq $ready.new_id -and $newPairHash -cne $pairHash -and (Digest $trayExe) -ceq $trayHash) 'actual revoked old pair repaired to distinct ID and exact new tray'
 $now=Get-Content -LiteralPath $launch -Raw|ConvertFrom-Json
 Assert ($now.sha256 -ceq $newHash -and ($now.os_user_grant|ConvertTo-Json -Depth 6 -Compress) -ceq $receipt -and $now.name -ceq $prior.name -and $now.relay -ceq $prior.relay -and $now.root -ceq $prior.root) 'exact local consent/device name retained'
 Assert ($failed -match '^(Exact startup task did not remain running|Scheduler demand-start rejected)' -and (TaskPreserved) -and -not(Test-Path -LiteralPath $linkPath) -and -not(Test-Path -LiteralPath $backup)) 'actual existing no-WTS startup task retained exact XML and ACL'
 Assert ((Digest $reopen) -ceq $reopenHash) 'exact existing user-owned Start menu link unchanged'
 $global:Answers=@();$out=@(& (Join-Path $base 'approved.ps1') 6>&1)
 Assert (($out|Out-String) -match 'Pairing is valid; nothing changed' -and $global:Prompts -eq 5 -and $global:Downloads -eq 2 -and (Digest $pair) -ceq $newPairHash -and (TaskPreserved)) 'same-version valid pair read-only no-op'
 [IO.File]::WriteAllText((Join-Path $base 'mock\status-fault'),'unknown')
 $out=@(& (Join-Path $base 'approved.ps1') 6>&1)
 Assert (($out|Out-String) -match 'Pairing status unavailable; nothing changed' -and $global:Prompts -eq 5 -and $global:Downloads -eq 2 -and (Digest $pair) -ceq $newPairHash -and (TaskPreserved)) 'same-version unknown status never prompts repair or mutates anything'
 Remove-Item -LiteralPath (Join-Path $base 'mock\status-fault')
 [IO.File]::WriteAllText((Join-Path $base ('mock\owner-revoke-'+$ready.new_id)),'owner deliberately revoked again')
 $global:Answers=@('CANCEL');$cancelled=$false
 try{& (Join-Path $base 'approved.ps1') -LoginStartup}catch{$cancelled=$_.Exception.Message -eq 'Cancelled; no installation, upgrade or startup change.'}
 Assert ($cancelled -and $global:Prompts -eq 6 -and $global:Downloads -eq 2 -and (Digest $pair) -ceq $newPairHash -and (TaskPreserved)) 'same-version authenticated revoked status prompts explicit REPAIR; cancel preserves exact pair'
 Write-Output 'PASS actual previous public package upgrade, explicit revoked repair consent, no unknown-state mutation, exact task retained'
}finally{
 if(ExactTask){if(-not(TaskPreserved)){throw 'Unknown or active synthetic task retained; no force mutation'};$folder.DeleteTask($taskName,0)}
 if(Test-Path -LiteralPath $reopen){if(!$reopenHash -or (Digest $reopen) -cne $reopenHash){throw 'Unknown Start menu shortcut retained'};[IO.File]::Delete($reopen)}
 if(Test-Path -LiteralPath $backup){throw 'Exact synthetic rollback backup retained; no broad cleanup'}
 if(Test-Path -LiteralPath $linkPath){throw 'Unexpected Startup shortcut retained; no broad cleanup'}
 if(Test-Path -LiteralPath $prefix){Remove-Item -LiteralPath $prefix -Recurse -Force -ErrorAction Stop}
}
'@
 $workerPath=Join-Path $base 'worker.ps1'
 [IO.File]::WriteAllText($workerPath,$body.Replace('__BASE__',$base).Replace('__SID__',$sid).Replace('__ORIGIN__',$origin).Replace('__NEWHASH__',$agentHash).Replace('__TRAYHASH__',$trayHash),[Text.UTF8Encoding]::new($true))
 $tokens=$null;$errors=$null;[Management.Automation.Language.Parser]::ParseFile($workerPath,[ref]$tokens,[ref]$errors)|Out-Null
 Assert ($errors.Count -eq 0) 'exact disposable worker parses PS5'
 $worker=Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Credential $credential -LoadUserProfile -WorkingDirectory $base -ArgumentList @('-NoProfile','-NonInteractive','-File',('"{0}"' -f $workerPath)) -RedirectStandardOutput (Join-Path $base 'worker.out') -RedirectStandardError (Join-Path $base 'worker.err') -PassThru
 $null=$worker.Handle
 if(!$worker.WaitForExit(180000)){throw 'Actual ordinary installer proof deadline; no force stop'}
 $worker.WaitForExit()
 Get-Content -LiteralPath (Join-Path $base 'worker.out')
 if(Test-Path -LiteralPath (Join-Path $base 'worker.err')){Get-Content -LiteralPath (Join-Path $base 'worker.err')}
 $stats=Get-Content -LiteralPath (Join-Path $mockDir 'stats.json') -Raw|ConvertFrom-Json
 Assert ($worker.ExitCode -eq 0 -and $stats.start -eq 2 -and $stats.poll -eq 4 -and $stats.self_revoke -eq 0 -and @($stats.approved).Count -eq 2 -and $stats.unexpected -eq 0 -and @($stats.runtime).Count -eq 1 -and $stats.runtime[0].name -ceq 'probe' -and @($stats.runtime[0].frames) -contains 'probe_close') 'exact actual old-to-new pairing counts and one authenticated readiness probe, no extra session'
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
