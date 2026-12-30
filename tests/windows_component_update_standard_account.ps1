param([Parameter(Mandatory=$true)][string]$Agent,[Parameter(Mandatory=$true)][string]$Fixture)
$ErrorActionPreference='Stop'
if(!$env:GITHUB_ACTIONS -or !$env:RUNNER_TEMP){throw 'Disposable CI runner required'}
$Fixture=(Resolve-Path -LiteralPath $Fixture).Path
$nonce=[Guid]::NewGuid().ToString('N');$user='aic'+$nonce.Substring(0,12)
$lab=Join-Path "$env:SystemDrive\" ("aic-component-update-"+$nonce)
$account=$null;$child=$null;$mock=$null;$https=$null
try{
 $bytes=New-Object byte[] 32;$rng=[Security.Cryptography.RandomNumberGenerator]::Create()
 try{$rng.GetBytes($bytes)}finally{$rng.Dispose()}
 $pw=ConvertTo-SecureString ([Convert]::ToBase64String($bytes)+'!aA1') -AsPlainText -Force
 $account=New-LocalUser -Name $user -Password $pw -AccountNeverExpires -Description 'Disposable signed Windows runtime proof'
 $sid=$account.SID.Value
 $users=Get-LocalGroup -SID 'S-1-5-32-545'
 if(-not(Get-LocalGroupMember -Group $users.Name|Where-Object {$_.SID.Value -ceq $sid})){Add-LocalGroupMember -Group $users.Name -Member $account}
 if(Get-LocalGroupMember -SID 'S-1-5-32-544'|Where-Object {$_.SID.Value -ceq $sid}){throw 'Unexpected administrator membership'}
 $credential=[Management.Automation.PSCredential]::new("$env:COMPUTERNAME\$user",$pw);$pw=$null
 New-Item -ItemType Directory -Path $lab|Out-Null
 & icacls.exe $lab /grant "*$($sid):(OI)(CI)M"|Out-Null
 if($LASTEXITCODE){throw 'Synthetic fixture ACL failure'}
 Copy-Item -LiteralPath (Resolve-Path -LiteralPath $Agent).Path -Destination (Join-Path $lab 'agent.exe')
 $mockDir=Join-Path $lab 'mock';New-Item -ItemType Directory -Path $mockDir|Out-Null
 Copy-Item -LiteralPath (Join-Path $Fixture 'offer.json') -Destination $mockDir
 $mockScript=(Resolve-Path -LiteralPath 'tests/windows_os_user_repair_mock.py').Path
 $httpsScript=(Resolve-Path -LiteralPath 'tests/stage_windows_component_update.py').Path
 $python=(Get-Command python).Source
 $mock=Start-Process -FilePath $python -ArgumentList @(('"{0}"' -f $mockScript),('"{0}"' -f $mockDir),'--component-update') -PassThru
 $https=Start-Process -FilePath $python -ArgumentList @(('"{0}"' -f $httpsScript),'serve',('"{0}"' -f $Fixture)) -PassThru
 $null=$mock.Handle;$null=$https.Handle
 $until=[DateTime]::UtcNow.AddSeconds(20)
 while(!(Test-Path -LiteralPath (Join-Path $mockDir 'ready.json')) -or !(Test-Path -LiteralPath (Join-Path $Fixture 'https-ready'))){
  if($mock.HasExited -or $https.HasExited -or [DateTime]::UtcNow -ge $until){throw 'Independent loopback WSS/HTTPS fixtures not ready'}
  Start-Sleep -Milliseconds 100
 }
 $body=@'
$ErrorActionPreference='Stop'
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
$principal=[Security.Principal.WindowsPrincipal]::new($identity)
if($identity.User.Value -cne '__SID__' -or $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Not the expected ordinary fixture account'}
$lab='__LAB__';$agent=Join-Path $lab 'agent.exe'
$root=Join-Path $lab 'WorkingDirectory';$prefix=Join-Path $root 'good'
$pair=Join-Path $prefix 'os-user-pair.json';$launch=Join-Path $prefix 'launch.json'
$consent=Join-Path $prefix 'web-update-consent'
New-Item -ItemType Directory -Path $root|Out-Null
[IO.File]::WriteAllText((Join-Path $root 'sentinel.txt'),'UPGRADE-SENTINEL')
function Digest([string]$path){
 $sha=[Security.Cryptography.SHA256]::Create();$stream=[IO.File]::OpenRead($path)
 try{return [BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-','').ToLowerInvariant()}finally{$stream.Dispose();$sha.Dispose()}
}
function Native([string]$exe,[string[]]$argv,[string]$marker){
 $out=Join-Path $lab 'native.out';$err=Join-Path $lab 'native.err'
 $proc=Start-Process -FilePath $exe -ArgumentList @($argv|ForEach-Object {'"'+$_+'"'}) -RedirectStandardOutput $out -RedirectStandardError $err -PassThru
 $null=$proc.Handle
 if(!$proc.WaitForExit(90000)){throw 'Exact disposable native process timed out'}
 $proc.WaitForExit()
 $text=(Get-Content -LiteralPath $out -Raw)+(Get-Content -LiteralPath $err -Raw)
 if($proc.ExitCode -ne 0 -or ($marker -and !$text.Contains($marker))){
   Write-Output ('Native stage '+$argv[0]+' exit '+$proc.ExitCode+' expected '+$marker)
   Get-Content -LiteralPath $err -TotalCount 20|ForEach-Object{Write-Output ($_ -replace '[A-Za-z0-9_-]{40,}','[redacted]')}
   throw 'Actual Windows proof native command failed'
 }
 $proc.Dispose()
}
try{
 $relay=(Get-Content -LiteralPath (Join-Path $lab 'mock\ready.json') -Raw|ConvertFrom-Json).origin
 if($relay -cnotmatch '^http://127\.0\.0\.1:[0-9]+/$'){throw 'Non-loopback fixture refused'}
 $digest=Digest $agent
 Native $agent @('version') 'AI Commander v0.3.10'
 Native $agent @('install','--prefix',$prefix,'--sha256',$digest,'--relay',$relay,'--root',$root,'--name','good','--access-mode','os-user','--confirm-os-user-access') 'Verified dormant OS-user installation'
 $installed=Join-Path $prefix 'agent.exe'
 Native $installed @('remote','--repair-os-user-pair','--prefix',$prefix) 'Verified OS-user pairing repaired.'
 Native $installed @('remote','--allow-web-updates','--prefix',$prefix) 'Web updates: enabled.'
 $original=@((Digest $installed),(Digest $pair),(Digest $launch),(Digest $consent))
 Write-Output 'PASS actual standard-account installation, native pairing and owner-private web-update consent'
 Native $installed @('remote','--resume-os-user','--prefix',$prefix) ''
 $marker=Join-Path $lab 'component-handoff'
 $requestId=[Guid]::Empty
 if(!(Test-Path -LiteralPath $marker) -or ![Guid]::TryParse([IO.File]::ReadAllText($marker),[ref]$requestId)){throw 'No verified Windows component handoff'}
 $current=@((Digest $installed),(Digest $pair),(Digest $launch),(Digest $consent))
 if(($current -join ':') -cne ($original -join ':') -or (Test-Path -LiteralPath (Join-Path $prefix 'update-journal.json'))){throw 'Test handoff mutated installed image, pair, receipt or consent'}
 Write-Output 'PASS actual independent signed Windows runtime exact handoff, native image/pair/receipt/consent unchanged'
}finally{
 if(Test-Path -LiteralPath $prefix){
   $entry=Get-Item -LiteralPath $prefix -Force
   if(($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or ([IO.Directory]::GetAccessControl($prefix).GetOwner([Security.Principal.SecurityIdentifier]).Value -cne '__SID__')){throw 'Wrong disposable prefix identity'}
   Remove-Item -LiteralPath $prefix -Recurse -Force -ErrorAction Stop
 }
}
'@
 $script=Join-Path $lab 'worker.ps1'
 [IO.File]::WriteAllText($script,$body.Replace('__SID__',$sid).Replace('__LAB__',$lab),[Text.UTF8Encoding]::new($true))
 $tokens=$null;$errors=$null;[Management.Automation.Language.Parser]::ParseFile($script,[ref]$tokens,[ref]$errors)|Out-Null
 if($errors.Count){throw 'Exact generated worker syntax failed'}
 $child=Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Credential $credential -LoadUserProfile -WorkingDirectory $lab -ArgumentList @('-NoProfile','-NonInteractive','-File',('"{0}"' -f $script)) -RedirectStandardOutput (Join-Path $lab 'worker.out') -RedirectStandardError (Join-Path $lab 'worker.err') -PassThru
 $null=$child.Handle
 if(!$child.WaitForExit(180000)){throw 'Disposable ordinary account proof timed out'}
 $child.WaitForExit()
 Get-Content -LiteralPath (Join-Path $lab 'worker.out');Get-Content -LiteralPath (Join-Path $lab 'worker.err')
 if($child.ExitCode){throw 'Ordinary Windows component proof failed'}
 $stats=Get-Content -LiteralPath (Join-Path $mockDir 'stats.json') -Raw|ConvertFrom-Json
 if($stats.unexpected -ne 0 -or $stats.start -ne 1 -or @($stats.approved).Count -ne 1 -or @($stats.scenarios).Count -ne 1 -or !$stats.scenarios[0].component_handoff -or !$stats.scenarios[0].component_busy -or !$stats.scenarios[0].blocked_during_prepare -or $stats.scenarios[0].jobs -ne 8){throw 'Exact native signed runtime transcript mismatch'}
 $downloads=@(Get-Content -LiteralPath (Join-Path $Fixture 'downloads.txt'))
 if(($downloads -join '|') -cne '/install/v0.3.11/manifest/windows|/install/v0.3.11/packages/ai-commander-v0.3.11-windows-x64-agent.zip'){throw 'Wrong Windows component download sequence'}
 Write-Output 'PASS real HTTPS independent Windows manifest and archive, exact authenticated standard-user handoff'
}finally{
 if($child -and !$child.HasExited){throw 'Exact fixture worker still active: no account or prefix cleanup'}
 if($child){$child.Dispose()}
 foreach($process in @($mock,$https)){if($process){if(!$process.HasExited){$process.Kill();$process.WaitForExit(5000)|Out-Null};$process.Dispose()}}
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
