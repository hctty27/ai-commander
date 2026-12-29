# Actual ordinary-account, owner-private NTFS sharing/atomic replace proof.
# Extract only exact candidate functions; no installation, network or task.
param([string]$Script='scripts/install-remote-windows-v0.2.2-candidate.ps1')
$ErrorActionPreference='Stop'
if(!$env:GITHUB_ACTIONS -or !$env:RUNNER_TEMP){throw 'Disposable hosted Windows runner required'}
$repo=(Resolve-Path $Script).Path
$new=[IO.File]::ReadAllText($repo).Replace("`r`n","`n")
$start=$new.IndexOf('function InitializeTrayStatusReader {',[StringComparison]::Ordinal)
$end=$new.IndexOf('function DemandStart($task,[string]$mode){',[StringComparison]::Ordinal)
if($start -lt 0 -or $end -le $start){throw 'Exact tray status reader missing'}
$nonce=[Guid]::NewGuid().ToString('N');$base=Join-Path "$env:SystemDrive\" ('aic-status-race-'+$nonce)
$user='aic'+$nonce.Substring(0,12);$account=$null;$sid=$null;$worker=$null;$failure=$null
$utf8=[Text.UTF8Encoding]::new($false)
function Assert([bool]$ok,[string]$label){if(!$ok){throw $label};Write-Output ('PASS '+$label)}
try{
 New-Item -ItemType Directory -Path $base|Out-Null
 $bytes=New-Object byte[] 32;$rng=[Security.Cryptography.RandomNumberGenerator]::Create();try{$rng.GetBytes($bytes)}finally{$rng.Dispose()}
 $pw=ConvertTo-SecureString ([Convert]::ToBase64String($bytes)+'!aA1') -AsPlainText -Force
 $account=New-LocalUser -Name $user -Password $pw -AccountNeverExpires -Description 'Disposable status sharing proof'
 $sid=$account.SID.Value
 $users=Get-LocalGroup -SID ([Security.Principal.SecurityIdentifier]::new('S-1-5-32-545'))
 if(-not(Get-LocalGroupMember -Group $users.Name|Where-Object {$_.SID.Value -ceq $sid})){Add-LocalGroupMember -Group $users.Name -Member $account}
 Assert (-not(Get-LocalGroupMember -SID 'S-1-5-32-544'|Where-Object {$_.SID.Value -ceq $sid})) 'actual disposable ordinary account'
 $credential=[Management.Automation.PSCredential]::new("$env:COMPUTERNAME\$user",$pw);$pw=$null
 & icacls.exe $base /grant "*$($sid):(OI)(CI)M"|Out-Null
 if($LASTEXITCODE -ne 0){throw 'Disposable directory ACL failed'}
 [IO.File]::WriteAllText((Join-Path $base 'candidate.ps1'),$new,$utf8)
 $body=@'
$ErrorActionPreference='Stop'
$lab='__BASE__';$sid='__SID__'
$id=[Security.Principal.WindowsIdentity]::GetCurrent()
$principal=[Security.Principal.WindowsPrincipal]::new($id)
if($id.User.Value -cne $sid -or $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Unexpected ordinary token'}
function Assert([bool]$ok,[string]$label){if(!$ok){throw $label};Write-Output ('PASS '+$label)}
$ownTemp=Join-Path $lab 'ordinary-temp';New-Item -ItemType Directory -Path $ownTemp|Out-Null
if([IO.Directory]::GetAccessControl($ownTemp).GetOwner([Security.Principal.SecurityIdentifier]).Value -cne $sid){throw 'Ordinary temp owner mismatch'}
$env:TEMP=$ownTemp;$env:TMP=$ownTemp
$prefix=Join-Path $lab 'status';New-Item -ItemType Directory -Path $prefix|Out-Null
$drive=[IO.DriveInfo]::new($prefix.Substring(0,3))
Assert ($drive.DriveType -eq 'Fixed' -and $drive.DriveFormat -eq 'NTFS') 'actual fixed NTFS fixture'
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $lab 'candidate.ps1'),[ref]$tokens,[ref]$errors)
Assert ($errors.Count -eq 0) 'exact candidate PS5 syntax'
$names=@('FixedPath','PrivateFile','InitializeTrayStatusReader','AssertHeldTrayStatusPrivate','IsTraySharingViolation','ReadFreshTrayStatus')
foreach($name in $names){
 $defs=@($ast.FindAll({param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq $name},$true))
 Assert ($defs.Count -eq 1) "exact function definition $name"
 Invoke-Expression $defs[0].Extent.Text
}
$utf8=[Text.UTF8Encoding]::new($false)
$path=Join-Path $prefix 'tray-status.txt'
$replacement=Join-Path $prefix 'new-status.txt';$alias=Join-Path $prefix 'alias.txt'
$race=$null;$ready=$null
function Mark([int]$stage,[int]$state){return ("AIC_TRAY_STATUS_V1"+[char]10+("stage={0:00}" -f $stage)+[char]10+"state=$state"+[char]10)}
function WritePrivate([string]$target,[string]$text){
 if(Test-Path -LiteralPath $target){throw 'Synthetic status test must create a new file'}
 [IO.File]::WriteAllText($target,$text,$utf8)
 $owner=[IO.File]::GetAccessControl($target,[Security.AccessControl.AccessControlSections]::Owner).GetOwner([Security.Principal.SecurityIdentifier]).Value
 if($owner -cne $sid){throw 'Fresh synthetic status owner mismatch'}
 $acl=[Security.AccessControl.FileSecurity]::new()
 # Only access DACL; never ask ordinary account to modify owner/audit.
 $acl.SetSecurityDescriptorSddlForm("D:P(A;;FRFWSD;;;$sid)",[Security.AccessControl.AccessControlSections]::Access)
 [IO.File]::SetAccessControl($target,$acl)
}
function RemoveExact([string]$target){if(Test-Path -LiteralPath $target){[IO.File]::Delete($target)}}
function WriteWriterDiagnostic($exception){
 $e=$exception
 while($e -and $e -isnot [AggregateException]){$e=$e.InnerException}
 if($e -is [AggregateException]){
   foreach($inner in $e.Flatten().InnerExceptions){
     $native=if($inner -is [ComponentModel.Win32Exception]){$inner.NativeErrorCode}else{-1}
     Write-Output ('WRITER_FAILURE type='+$inner.GetType().FullName+' native_error='+$native+' hresult='+$inner.HResult)
   }
 }else{
   Write-Output ('WRITER_FAILURE type='+$exception.GetType().FullName+' hresult='+$exception.HResult)
 }
}
function WaitWriter($task,[int]$milliseconds,[string]$label){
 try{Assert ($task.Wait($milliseconds)) $label}catch{WriteWriterDiagnostic $_.Exception;throw}
}
try{
$started=[DateTime]::UtcNow.AddSeconds(-2)
Assert ($null -eq (ReadFreshTrayStatus $started)) 'missing status not ready'
WritePrivate $path (Mark 19 1)
$status=ReadFreshTrayStatus $started
Assert ($status.Stage -eq 19 -and $status.State -eq 1) 'actual held ordinary protected status ready'
[IO.File]::SetLastWriteTimeUtc($path,[DateTime]::UtcNow.AddMinutes(-2))
Assert ($null -eq (ReadFreshTrayStatus $started)) 'valid stale status not ready'
RemoveExact $path
WritePrivate $path (Mark 19 0)
# Test-only kernel handles reproduce the actual writer's DELETE + SHARE_READ
# collision and same-volume atomic replacement. No product mocking.
Add-Type -TypeDefinition @"
using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using System.Runtime.InteropServices;
using System.ComponentModel;
using Microsoft.Win32.SafeHandles;
public static class AicStatusRaceFixture {
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
 static extern SafeFileHandle CreateFileW(string path,uint access,uint share,IntPtr sa,uint creation,uint flags,IntPtr template);
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
 static extern bool MoveFileExW(string oldPath,string newPath,uint flags);
 public static Task Begin(string target,string replacement,int milliseconds,ManualResetEventSlim ready){
  return Task.Run(delegate {
   using(var file=CreateFileW(target,0x80010000,1,IntPtr.Zero,3,0x00200000,IntPtr.Zero)){
    if(file.IsInvalid)throw new Win32Exception(Marshal.GetLastWin32Error());
    ready.Set();Thread.Sleep(milliseconds);
   }
   if(!String.IsNullOrEmpty(replacement)){
    for(int i=0;i<50;i++){
     if(MoveFileExW(replacement,target,1|8))return;
     int error=Marshal.GetLastWin32Error();
     if(error!=32)throw new Win32Exception(error);
     Thread.Sleep(10);
    }
    throw new IOException("Synthetic atomic replace timeout");
   }
  });
 }
}
"@
WritePrivate $replacement (Mark 19 1)
$ready=[Threading.ManualResetEventSlim]::new($false);$race=[AicStatusRaceFixture]::Begin($path,$replacement,180,$ready)
Assert ($ready.Wait(5000)) 'actual writer holds DELETE access with SHARE_READ'
$got32=$false
try{$f=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read);$f.Dispose()}catch{$got32=IsTraySharingViolation $_.Exception}
Assert $got32 'actual original reader hits Win32 sharing violation 32'
$status=ReadFreshTrayStatus $started
Assert ($null -eq $status -or ($status.Stage -eq 19 -and $status.State -in @(0,1))) 'actual contention reader never throws or invents readiness'
WaitWriter $race 3000 'actual same-volume writer replacement completed'
$status=ReadFreshTrayStatus $started
Assert ($status.Stage -eq 19 -and $status.State -eq 1 -and -not(Test-Path -LiteralPath $replacement)) 'fresh exact replaced status is ready'
$ready.Dispose();$ready=$null
# Persistent short-duration contention exhausts only inner four attempts;
# outer startup poll can continue. No change to share mask.
$ready=[Threading.ManualResetEventSlim]::new($false);$race=[AicStatusRaceFixture]::Begin($path,$null,2200,$ready)
Assert ($ready.Wait(5000)) 'actual second writer hold'
$watch=[Diagnostics.Stopwatch]::StartNew();$status=ReadFreshTrayStatus $started;$watch.Stop()
Assert ($null -eq $status -and -not $race.IsCompleted -and $watch.ElapsedMilliseconds -lt 1800) 'bounded sharing retry exhausted as not-ready, not terminal'
WaitWriter $race 5000 'actual writer released'
Assert ((ReadFreshTrayStatus $started).State -eq 1) 'ready restored after actual hold release'
$ready.Dispose();$ready=$null
Assert (-not(IsTraySharingViolation ([UnauthorizedAccessException]::new('denied'))) -and -not(IsTraySharingViolation ([IO.IOException]::new('generic failure'))) -and -not(IsTraySharingViolation ([System.ComponentModel.Win32Exception]::new(5)))) 'only sharing error retried, denied/generic errors terminal'
function ExpectTerminal([string]$label){
 $caught=$false
 try{$null=ReadFreshTrayStatus $started}catch{if(IsTraySharingViolation $_.Exception){throw 'Invalid fixture unexpectedly treated as sharing'};$caught=$true}
 Assert $caught $label
}
RemoveExact $path;WritePrivate $path (Mark 20 1);ExpectTerminal 'malformed stage terminal'
RemoveExact $path;WritePrivate $path ('A'*65);ExpectTerminal 'oversized file terminal'
RemoveExact $path;WritePrivate $path (Mark 19 1)
$acl=[IO.File]::GetAccessControl($path)
$rule=[Security.AccessControl.FileSystemAccessRule]::new(([Security.Principal.SecurityIdentifier]::new('S-1-5-32-545')),[Security.AccessControl.FileSystemRights]::Read,[Security.AccessControl.AccessControlType]::Allow)
$acl.AddAccessRule($rule);[IO.File]::SetAccessControl($path,$acl)
ExpectTerminal 'wrong owner-private ACL terminal'
RemoveExact $path;WritePrivate $path (Mark 19 1)
New-Item -ItemType HardLink -Path $alias -Target $path -ErrorAction Stop|Out-Null
ExpectTerminal 'actual hardlink identity terminal'
Assert ([IO.File]::ReadAllText($alias) -ceq (Mark 19 1)) 'hardlink control bytes not mutated'
RemoveExact $alias;RemoveExact $path
New-Item -ItemType Directory -Path $path|Out-Null;ExpectTerminal 'directory not interpreted as missing/ready';Remove-Item -LiteralPath $path
WritePrivate $path (Mark 19 1)
Assert ((ReadFreshTrayStatus $started).State -eq 1) 'valid owner-private status still works after terminal controls'
RemoveExact $path
Write-Output 'PASS actual sharing violation bounded retry and exact held status guards'
}finally{
 # Never race cleanup against the exact synthetic writer.
 if($race -and -not $race.IsCompleted){
   try{$null=$race.Wait(5000)}catch{WriteWriterDiagnostic $_.Exception}
   if(-not $race.IsCompleted){throw 'Exact synthetic writer still active; no force owner cleanup'}
 }
 if($ready){$ready.Dispose()}
 # The ordinary owner, not the runner admin, removes only the three known
 # disposable fixture leaves. Unknown entries or wrong ownership refuse.
 foreach($target in @($alias,$replacement,$path)){
   if(Test-Path -LiteralPath $target){
     $entry=Get-Item -LiteralPath $target -Force
     if($entry.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Unexpected synthetic cleanup reparse point'}
     $owner=if($entry.PSIsContainer){[IO.Directory]::GetAccessControl($target,[Security.AccessControl.AccessControlSections]::Owner).GetOwner([Security.Principal.SecurityIdentifier]).Value}else{[IO.File]::GetAccessControl($target,[Security.AccessControl.AccessControlSections]::Owner).GetOwner([Security.Principal.SecurityIdentifier]).Value}
     if($owner -cne $sid){throw 'Unexpected synthetic cleanup owner'}
     if($entry.PSIsContainer){[IO.Directory]::Delete($target,$false)}else{[IO.File]::Delete($target)}
   }
 }
 if(@([IO.Directory]::GetFileSystemEntries($prefix)).Count){throw 'Unexpected synthetic status directory contents; no broad removal'}
 [IO.Directory]::Delete($prefix,$false)
 Write-Output 'PASS exact ordinary owner status leaves cleaned'
}
'@
 $workerPath=Join-Path $base 'worker.ps1';[IO.File]::WriteAllText($workerPath,$body.Replace('__BASE__',$base).Replace('__SID__',$sid),[Text.UTF8Encoding]::new($true))
 $tokens=$null;$errors=$null;[Management.Automation.Language.Parser]::ParseFile($workerPath,[ref]$tokens,[ref]$errors)|Out-Null
 Assert ($errors.Count -eq 0) 'exact test worker PS5 syntax'
 $worker=Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Credential $credential -LoadUserProfile -WorkingDirectory $base -ArgumentList @('-NoProfile','-NonInteractive','-File',('"{0}"' -f $workerPath)) -RedirectStandardOutput (Join-Path $base 'worker.out') -RedirectStandardError (Join-Path $base 'worker.err') -PassThru
 $null=$worker.Handle
 if(!$worker.WaitForExit(60000)){throw 'Exact ordinary fixture did not stop; no force'}
 $worker.WaitForExit()
 Get-Content -LiteralPath (Join-Path $base 'worker.out')
 if(Test-Path -LiteralPath (Join-Path $base 'worker.err')){Get-Content -LiteralPath (Join-Path $base 'worker.err')}
 $report=Get-Content -LiteralPath (Join-Path $base 'worker.out')
 Assert ($worker.ExitCode -eq 0 -and $report -ccontains 'PASS actual sharing violation bounded retry and exact held status guards' -and $report -ccontains 'PASS exact ordinary owner status leaves cleaned') 'actual ordinary status proof completed'
}catch{$failure=$_.Exception.Message;Write-Output ('FAIL '+$failure)}
finally{
 if($worker -and -not $worker.HasExited){throw 'Exact fixture worker active; no force cleanup/account change'}
 if($worker){$worker.Dispose()}
 if($account){
   if(Test-Path -LiteralPath (Join-Path $base 'status')){throw 'Exact owner status cleanup not confirmed; no admin account/file mutation'}
   $profile=Get-CimInstance Win32_UserProfile -Filter "SID='$sid'"
   if($profile){
     $until=[DateTime]::UtcNow.AddSeconds(5)
     while($profile.Loaded -and -not $profile.Special -and [DateTime]::UtcNow -lt $until){Start-Sleep -Milliseconds 200;$profile=Get-CimInstance Win32_UserProfile -Filter "SID='$sid'"}
     if($profile){if($profile.Loaded -or $profile.Special){$failure='Exact synthetic profile retained; no force unload'}else{$profile|Remove-CimInstance -ErrorAction Stop}}
   }
   Remove-LocalUser -SID ([Security.Principal.SecurityIdentifier]::new($sid)) -ErrorAction Stop
 }
 if(Test-Path -LiteralPath $base){Remove-Item -LiteralPath $base -Recurse -Force -ErrorAction Stop}
}
if($failure){throw $failure}
