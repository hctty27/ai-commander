param([Parameter(Mandatory=$true)][string]$Agent,[Parameter(Mandatory=$true)][string]$Harness,[Parameter(Mandatory=$true)][string]$Tray)
$ErrorActionPreference='Stop'
if(!$env:GITHUB_ACTIONS -or !$env:RUNNER_TEMP){throw 'Disposable CI runner required'}
$nonce=[Guid]::NewGuid().ToString('N');$user='aic'+$nonce.Substring(0,12)
$lab=Join-Path "$env:SystemDrive\" ("aic-tray-repair-"+$nonce)
$account=$null;$worker=$null;$mock=$null
try{
 $bytes=New-Object byte[] 32;$rng=[Security.Cryptography.RandomNumberGenerator]::Create()
 try{$rng.GetBytes($bytes)}finally{$rng.Dispose()}
 $pw=ConvertTo-SecureString ([Convert]::ToBase64String($bytes)+'!aA1') -AsPlainText -Force
 $account=New-LocalUser -Name $user -Password $pw -AccountNeverExpires -Description 'Disposable actual tray controller pairing proof'
 $sid=$account.SID.Value
 $users=Get-LocalGroup -SID 'S-1-5-32-545'
 if(-not(Get-LocalGroupMember -Group $users.Name|Where-Object {$_.SID.Value -ceq $sid})){Add-LocalGroupMember -Group $users.Name -Member $account}
 if(Get-LocalGroupMember -SID 'S-1-5-32-544'|Where-Object {$_.SID.Value -ceq $sid}){throw 'Unexpected admin membership'}
 $credential=[Management.Automation.PSCredential]::new("$env:COMPUTERNAME\$user",$pw);$pw=$null
 New-Item -ItemType Directory -Path $lab|Out-Null
 & icacls.exe $lab /grant "*$($sid):(OI)(CI)M"|Out-Null
 if($LASTEXITCODE){throw 'Synthetic fixture ACL failure'}
 Copy-Item -LiteralPath (Resolve-Path -LiteralPath $Agent).Path -Destination (Join-Path $lab 'agent.exe')
 Copy-Item -LiteralPath (Resolve-Path -LiteralPath $Harness).Path -Destination (Join-Path $lab 'tray-tests.exe')
 Copy-Item -LiteralPath (Resolve-Path -LiteralPath $Tray).Path -Destination (Join-Path $lab 'agent-tray.exe')
 $mockDir=Join-Path $lab 'mock';New-Item -ItemType Directory -Path $mockDir|Out-Null
 $mockScript=(Resolve-Path -LiteralPath 'tests/windows_os_user_repair_mock.py').Path
 $mock=Start-Process -FilePath (Get-Command python).Source -ArgumentList @(('"{0}"' -f $mockScript),('"{0}"' -f $mockDir),'--tray-graceful-stop') -PassThru
 $null=$mock.Handle
 $until=[DateTime]::UtcNow.AddSeconds(15)
 while(-not(Test-Path -LiteralPath (Join-Path $mockDir 'ready.json'))){if($mock.HasExited -or [DateTime]::UtcNow -ge $until){throw 'Loopback relay fixture not ready'};Start-Sleep -Milliseconds 100}
 $body=@'
$ErrorActionPreference='Stop'
$id=[Security.Principal.WindowsIdentity]::GetCurrent()
$p=[Security.Principal.WindowsPrincipal]::new($id)
if($id.User.Value -cne '__SID__' -or $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Unexpected ordinary token'}
$lab='__LAB__';$script:setupActive=$false;$proofActive=$false;$agent=Join-Path $lab 'agent.exe';$harness=Join-Path $lab 'tray-tests.exe'
$root=Join-Path $lab 'WorkingDirectory';$prefix=Join-Path $root 'good'
New-Item -ItemType Directory -Path $root|Out-Null
[IO.File]::WriteAllText((Join-Path $root 'sentinel.txt'),'UPGRADE-SENTINEL')
$sha=[Security.Cryptography.SHA256]::Create();$stream=[IO.File]::OpenRead($agent)
try{$digest=[BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-','').ToLowerInvariant()}finally{$stream.Dispose();$sha.Dispose()}
$mockDir=Join-Path $lab 'mock';$relay=(Get-Content -LiteralPath (Join-Path $mockDir 'ready.json') -Raw|ConvertFrom-Json).origin
if($relay -cnotmatch '^http://127\.0\.0\.1:[0-9]+/$'){throw 'Unexpected non-loopback relay'}
function Native([string]$exe,[string[]]$argv,[string]$marker){
 $stdout=Join-Path $lab 'native-cli.out';$stderr=Join-Path $lab 'native-cli.err'
 $native=Start-Process -FilePath $exe -ArgumentList @($argv|ForEach-Object {'"'+$_+'"'}) -RedirectStandardOutput $stdout -RedirectStandardError $stderr -PassThru
 $null=$native.Handle;$script:setupActive=$true
 if(!$native.WaitForExit(20000)){throw 'Native synthetic setup timed out; no forced termination'}
 $native.WaitForExit();$script:setupActive=$false
 $found=(Get-Content -LiteralPath $stdout -Raw)
 if($native.ExitCode -ne 0 -or !$found.Contains($marker)){
   Write-Output ('Native stage '+$argv[0]+' exit '+$native.ExitCode+' expected '+$marker)
   Get-Content -LiteralPath $stderr -TotalCount 10|ForEach-Object{$line=$_.ToString() -replace '[A-Za-z0-9_-]{40,}','[redacted]';Write-Output ('NATIVE '+$line.Substring(0,[Math]::Min(250,$line.Length)))}
   throw 'Actual verified native setup failed'
 }
 $native.Dispose()
}
try{
Native $agent @('install','--prefix',$prefix,'--sha256',$digest,'--relay',$relay,'--root',$root,'--name','good','--access-mode','os-user','--confirm-os-user-access') 'Verified dormant OS-user installation'
$installed=Join-Path $prefix 'agent.exe'
Native $installed @('remote','--repair-os-user-pair','--prefix',$prefix) 'Verified OS-user pairing repaired.'
Write-Output 'PASS exact native installed ordinary account and initial synthetic paired receipt'
$traySource=Join-Path $lab 'ordinary-tray.exe'
# Native tray source intentionally requires exact ordinary account ownership.
# Copy parent-supplied inert build into a new file as the actual child.
[IO.File]::Copy((Join-Path $lab 'agent-tray.exe'),$traySource,$false)
if([IO.File]::GetAccessControl($traySource).GetOwner([Security.Principal.SecurityIdentifier]).Value -cne '__SID__'){throw 'native tray source not owned by actual ordinary fixture SID'}
$sha=[Security.Cryptography.SHA256]::Create();$stream=[IO.File]::OpenRead($traySource)
try{$trayHash=[BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-','').ToLowerInvariant()}finally{$stream.Dispose();$sha.Dispose()}
Native $installed @('upgrade-tray','--prefix',$prefix,'--tray-source',$traySource,'--sha256',$trayHash,'--from-sha256','absent') 'Verified Windows tray artifact;'
function FileDigest([string]$path){
 $sha=[Security.Cryptography.SHA256]::Create();$stream=[IO.File]::OpenRead($path)
 try{return [BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-','').ToLowerInvariant()}finally{$stream.Dispose();$sha.Dispose()}
}
$pairFile=Join-Path $prefix 'os-user-pair.json';$launchFile=Join-Path $prefix 'launch.json'
$pairHash=FileDigest $pairFile;$launchHash=FileDigest $launchFile
$pref=Join-Path $prefix 'tray-locale.txt'
if(Test-Path -LiteralPath $pref){throw 'unexpected locale on fresh synthetic v3 receipt'}
Native $installed @('--set-installer-locale','--prefix',$prefix,'--locale','zh') 'Verified local installer language preference;'
if([IO.File]::ReadAllText($pref) -cne ('zh'+[char]10)){throw 'exact zh preference not published'}
$acl=[IO.File]::GetAccessControl($pref)
$rules=@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
if($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -cne '__SID__' -or !$acl.AreAccessRulesProtected -or $rules.Count -ne 1 -or $rules[0].IdentityReference.Value -cne '__SID__' -or $rules[0].AccessControlType -ne 'Allow' -or $rules[0].IsInherited -or [int]$rules[0].FileSystemRights -ne 0x13019f){throw 'locale not exact owner-private metadata'}
Native $installed @('--set-installer-locale','--prefix',$prefix,'--locale','en') 'Verified local installer language preference;'
if([IO.File]::ReadAllText($pref) -cne ('en'+[char]10)){throw 'exact en preference not published'}
$time=[IO.File]::GetLastWriteTimeUtc($pref);$prefHash=FileDigest $pref
Native $installed @('--set-installer-locale','--prefix',$prefix,'--locale','en') 'Verified local installer language preference;'
if((FileDigest $pref) -cne $prefHash -or [IO.File]::GetLastWriteTimeUtc($pref) -ne $time){throw 'same locale rewrote existing preference'}
$rejected=Start-Process -FilePath $installed -ArgumentList @('--set-installer-locale','--prefix',('"'+$prefix+'"'),'--locale','ZH') -RedirectStandardOutput (Join-Path $lab 'locale-error.out') -RedirectStandardError (Join-Path $lab 'locale-error.err') -PassThru
$null=$rejected.Handle
if(!$rejected.WaitForExit(10000)){throw 'invalid locale command did not stop'}
$rejected.WaitForExit()
if($rejected.ExitCode -eq 0 -or (FileDigest $pref) -cne $prefHash -or (FileDigest $pairFile) -cne $pairHash -or (FileDigest $launchFile) -cne $launchHash){throw 'invalid locale or preference mutation altered local consent/pairing'}
$rejected.Dispose()
Write-Output 'PASS actual locale zh/en atomic private preference, idempotent/invalid refusal, exact launch and pairing unchanged'
Native $harness @('--exact','agent_tray_update::tests::strict_published_stable_release_no_downgrade_or_arbitrary_origin','--nocapture') 'test result: ok. 1 passed;'
Native $harness @('--exact','agent_tray_update::tests::actual_metadata_http_fixture_bounds_no_redirect_and_no_credentials','--nocapture') 'test result: ok. 1 passed;'
Native $harness @('--exact','gui::tests::actual_single_modeless_status_panel_and_native_menu','--nocapture') 'PASS native single-window localized current/latest/update/error views'
Native $harness @('--exact','gui::tests::button_focus_changes_only_the_fill_and_never_draws_a_border','--nocapture') 'test result: ok. 1 passed;'
Write-Output 'PASS actual native update metadata/strict versions and distinct origin, modeless localized views'
$env:AIC_TRAY_GRACEFUL_STOP_FIXTURE='disposable-ci'
Native $harness @('--exact','gui::tests::actual_owner_bound_graceful_stop_event_refuses_wrong_identity_and_acl','--nocapture') 'PASS actual owner-bound named stop event'
# Reproduce the real pre-v0.3.3 leftover: an inert, private-parent
# agent backup with a known unprotected owner/SYSTEM DACL. No journal exists.
$stale=Join-Path $prefix 'agent.exe.bak'
if(Test-Path -LiteralPath (Join-Path $prefix 'update-journal.json')){throw 'Unexpected pending transaction'}
[IO.File]::WriteAllText($stale,'obsolete legacy backup fixture')
$staleAcl=Get-Acl -LiteralPath $stale
if($staleAcl.GetOwner([Security.Principal.SecurityIdentifier]).Value -cne '__SID__'){throw 'Unexpected backup owner'}
$staleAcl.SetSecurityDescriptorSddlForm('D:(A;;FA;;;SY)(A;;FA;;;__SID__)',[Security.AccessControl.AccessControlSections]::Access)
Set-Acl -LiteralPath $stale -AclObject $staleAcl
$staleAcl=Get-Acl -LiteralPath $stale
if($staleAcl.AreAccessRulesProtected -or $staleAcl.GetOwner([Security.Principal.SecurityIdentifier]).Value -cne '__SID__'){throw 'Legacy backup fixture ACL did not match'}
Write-Output 'PASS created unprotected obsolete backup under actual ordinary account'
$env:AIC_TRAY_PAIR_CTRL_FIXTURE='disposable-ci';$env:AIC_TRAY_PAIR_CTRL_PREFIX=$prefix;$env:AIC_TRAY_PAIR_CTRL_MOCK=$mockDir
$native=Start-Process -FilePath $harness -ArgumentList @('--ignored','--exact','gui::tests::actual_controller_native_pairing_lifecycle','--nocapture') -RedirectStandardOutput (Join-Path $lab 'gui.out') -RedirectStandardError (Join-Path $lab 'gui.err') -PassThru
$null=$native.Handle;$proofActive=$true
if(!$native.WaitForExit(100000)){throw 'Native controller proof deadline; no forced termination'}
$native.WaitForExit();$proofActive=$false;$code=$native.ExitCode;$native.Dispose()
$output=Get-Content -LiteralPath (Join-Path $lab 'gui.out') -Raw
Write-Output $output
Get-Content -LiteralPath (Join-Path $lab 'gui.err')
if($code -ne 0 -or $output -notmatch 'test result: ok\. 1 passed;' -or $output -notmatch 'PASS native owned process stopped, exact pair receipt unchanged and absent endpoint refused' -or $output -notmatch 'PASS obsolete legacy backup replaced by the verified installed Windows image' -or $output -notmatch 'PASS actual Windows native update probe and refusal rollback'){throw 'Actual native controller pairing failed'}
$stats=Get-Content -LiteralPath (Join-Path $mockDir 'stats.json') -Raw|ConvertFrom-Json
if($stats.start -ne 1 -or @($stats.approved).Count -ne 1 -or $stats.self_revoke -ne 0 -or $stats.unexpected -ne 0 -or @($stats.scenarios).Count -ne 3 -or !$stats.scenarios[0].local_stop -or $stats.scenarios[0].jobs -ne 2 -or !$stats.scenarios[1].idle_stop -or $stats.scenarios[1].jobs -ne 1 -or !$stats.scenarios[2].native_update_probe -or $stats.scenarios[2].jobs -ne 0 -or $stats.native_update_refused -ne 1){throw 'Unexpected native pair/revoke/runtime count'}
if(-not(Test-Path -LiteralPath (Join-Path $prefix 'os-user-pair.json'))){throw 'Pair record unexpectedly changed or removed after graceful stop'}
Write-Output 'PASS exact native controller named stop, owned worker cleanup and pairing retained; no fake Explorer registration'
}finally{
 # The exact synthetic private installation is owner-only. Remove it
 # under this same ordinary test token after actual fixture children exit,
 # never by taking ownership from the outer administrator.
 if($proofActive -or $script:setupActive){throw 'Exact synthetic native child still active; no force cleanup'}
 if(Test-Path -LiteralPath $prefix){
  if($prefix -cne (Join-Path (Join-Path $lab 'WorkingDirectory') 'good')){throw 'Unexpected synthetic prefix'}
  $entry=Get-Item -LiteralPath $prefix -Force
  if(($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or ([IO.Directory]::GetAccessControl($prefix).GetOwner([Security.Principal.SecurityIdentifier]).Value -cne '__SID__')){throw 'Unexpected synthetic prefix identity'}
  $until=[DateTime]::UtcNow.AddSeconds(5)
  do{try{Remove-Item -LiteralPath $prefix -Recurse -Force -ErrorAction Stop;break}catch{if([DateTime]::UtcNow -ge $until){throw};Start-Sleep -Milliseconds 100}}while(Test-Path -LiteralPath $prefix)
 }
}
'@
 $script=Join-Path $lab 'worker.ps1'
 [IO.File]::WriteAllText($script,$body.Replace('__SID__',$sid).Replace('__LAB__',$lab),[Text.UTF8Encoding]::new($true))
 $tokens=$null;$errors=$null;[Management.Automation.Language.Parser]::ParseFile($script,[ref]$tokens,[ref]$errors)|Out-Null
 if($errors.Count){throw 'Exact fixture worker syntax failed'}
 $worker=Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Credential $credential -LoadUserProfile -WorkingDirectory $lab -ArgumentList @('-NoProfile','-NonInteractive','-File',('"{0}"' -f $script)) -RedirectStandardOutput (Join-Path $lab 'worker.out') -RedirectStandardError (Join-Path $lab 'worker.err') -PassThru
 $null=$worker.Handle
 if(!$worker.WaitForExit(140000)){throw 'Actual ordinary controller worker timed out; no forced termination'}
 $worker.WaitForExit()
 Get-Content -LiteralPath (Join-Path $lab 'worker.out');Get-Content -LiteralPath (Join-Path $lab 'worker.err')
 if($worker.ExitCode -ne 0){throw 'Actual ordinary controller worker failed'}
}finally{
 if($worker -and -not $worker.HasExited){throw 'Synthetic worker still active; no force cleanup or account change'}
 if($worker){$worker.Dispose()}
 if($mock){if(!$mock.HasExited){$mock.Kill();$mock.WaitForExit(5000)|Out-Null};$mock.Dispose()}
 if($account){
  $profile=Get-CimInstance Win32_UserProfile -Filter "SID='$sid'"
  if($profile){
    $until=[DateTime]::UtcNow.AddSeconds(5)
    while($profile.Loaded -and -not $profile.Special -and [DateTime]::UtcNow -lt $until){Start-Sleep -Milliseconds 200;$profile=Get-CimInstance Win32_UserProfile -Filter "SID='$sid'"}
    if($profile){if($profile.Loaded -or $profile.Special){throw 'Exact synthetic profile retained; no force unload'};$profile|Remove-CimInstance -ErrorAction Stop}
  }
  Remove-LocalUser -SID ([Security.Principal.SecurityIdentifier]::new($sid)) -ErrorAction Stop
 }
 if(Test-Path -LiteralPath $lab){Remove-Item -LiteralPath $lab -Recurse -Force -ErrorAction Stop}
}
