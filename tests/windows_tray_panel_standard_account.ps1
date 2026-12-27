param([Parameter(Mandatory=$true)][string]$Harness)
$ErrorActionPreference='Stop'
if(!$env:GITHUB_ACTIONS -or !$env:RUNNER_TEMP){throw 'Disposable hosted Windows runner required'}
$nonce=[Guid]::NewGuid().ToString('N');$lab=Join-Path "$env:SystemDrive\" ('aic-panel-'+$nonce)
$user='aic'+$nonce.Substring(0,12);$account=$null;$worker=$null;$sid=$null
try{
 New-Item -ItemType Directory -Path $lab|Out-Null
 $bytes=New-Object byte[] 32;$rng=[Security.Cryptography.RandomNumberGenerator]::Create();try{$rng.GetBytes($bytes)}finally{$rng.Dispose()}
 $pw=ConvertTo-SecureString ([Convert]::ToBase64String($bytes)+'!aA1') -AsPlainText -Force
 $account=New-LocalUser -Name $user -Password $pw -AccountNeverExpires -Description 'Disposable actual Win32 tray panel proof'
 $sid=$account.SID.Value
 $users=Get-LocalGroup -SID 'S-1-5-32-545'
 if(-not(Get-LocalGroupMember -Group $users.Name|Where-Object {$_.SID.Value -ceq $sid})){Add-LocalGroupMember -Group $users.Name -Member $account}
 if(Get-LocalGroupMember -SID 'S-1-5-32-544'|Where-Object {$_.SID.Value -ceq $sid}){throw 'Unexpected administrator account'}
 $credential=[Management.Automation.PSCredential]::new("$env:COMPUTERNAME\$user",$pw);$pw=$null
 & icacls.exe $lab /grant "*$($sid):(OI)(CI)M"|Out-Null
 if($LASTEXITCODE -ne 0){throw 'Fixture ACL failed'}
 $exe=Join-Path $lab 'tray-tests.exe';Copy-Item -LiteralPath (Resolve-Path $Harness).Path -Destination $exe
 $body=@'
$ErrorActionPreference='Stop'
$id=[Security.Principal.WindowsIdentity]::GetCurrent()
$p=[Security.Principal.WindowsPrincipal]::new($id)
if($id.User.Value -cne '__SID__' -or $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Unexpected ordinary token'}
Write-Output 'PASS actual disposable ordinary Windows account'
$exe='__EXE__'
$childOut=Join-Path (Split-Path -Parent $exe) 'native.out'
$childErr=Join-Path (Split-Path -Parent $exe) 'native.err'
$native=Start-Process -FilePath $exe -ArgumentList @('gui::tests::','--test-threads=1','--nocapture') -RedirectStandardOutput $childOut -RedirectStandardError $childErr -PassThru
$null=$native.Handle
Write-Output 'Native test process started; waiting for exact GUI harness exit'
if(!$native.WaitForExit(45000)){throw 'Native GUI harness still active after bounded wait; no force stop'}
$native.WaitForExit()
$code=$native.ExitCode
Write-Output ('Native GUI harness exit code decimal='+$code+' hex='+('{0:X8}' -f ([int]$code)))
Get-Content -LiteralPath $childOut
Get-Content -LiteralPath $childErr
$native.Dispose()
if($null -eq $code -or $code -ne 0){throw 'Actual Win32 tray tests failed'}
Write-Output 'PASS actual HWND modeless repeat/focus, close/reopen, live state controls, native localized menu; no child or notification shell invoked'
'@
 $script=Join-Path $lab 'proof.ps1'
 [IO.File]::WriteAllText($script,$body.Replace('__SID__',$sid).Replace('__EXE__',$exe),[Text.UTF8Encoding]::new($true))
 $out=Join-Path $lab 'out';$err=Join-Path $lab 'err'
 $worker=Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Credential $credential -LoadUserProfile -WorkingDirectory $lab -ArgumentList @('-NoProfile','-NonInteractive','-File',('"{0}"' -f $script)) -RedirectStandardOutput $out -RedirectStandardError $err -PassThru
 $null=$worker.Handle
 if(!$worker.WaitForExit(60000)){throw 'Actual ordinary panel proof deadline; no force stop'}
 $worker.WaitForExit()
 $output=Get-Content -LiteralPath $out -Raw;Write-Output $output;Get-Content -LiteralPath $err
 if($output -notmatch 'test result: ok\. 3 passed;' -or $output -notmatch 'actual native UI resources GDI/USER/working/private bytes'){throw 'Expected three exact GUI tests and resource snapshot missing'}
 if($worker.ExitCode -ne 0){throw 'Actual ordinary panel proof failed'}
}finally{
 if($worker -and -not $worker.HasExited){throw 'Exact synthetic worker active; no force cleanup'}
 if($worker){$worker.Dispose()}
 if($account){
  $profile=Get-CimInstance Win32_UserProfile -Filter "SID='$sid'"
  if($profile){
    $until=[DateTime]::UtcNow.AddSeconds(5)
    while($profile.Loaded -and -not $profile.Special -and [DateTime]::UtcNow -lt $until){Start-Sleep -Milliseconds 200;$profile=Get-CimInstance Win32_UserProfile -Filter "SID='$sid'"}
    if($profile){if($profile.Loaded -or $profile.Special){throw 'Synthetic profile retained; no force unload'};$profile|Remove-CimInstance -ErrorAction Stop}
  }
  Remove-LocalUser -SID ([Security.Principal.SecurityIdentifier]::new($sid)) -ErrorAction Stop
 }
 if(Test-Path -LiteralPath $lab){Remove-Item -LiteralPath $lab -Recurse -Force -ErrorAction Stop}
}
