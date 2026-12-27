# Actual disposable ordinary account Startup shortcut creation/invocation.
# No administrator group membership, elevation, UAC/account-right changes.
param([Parameter(Mandatory=$true)][string]$Agent)
$ErrorActionPreference='Stop'
if(!$env:GITHUB_ACTIONS -or !$env:RUNNER_TEMP){throw 'Disposable CI only'}
$parentIdentity=[Security.Principal.WindowsIdentity]::GetCurrent()
$parentPrincipal=[Security.Principal.WindowsPrincipal]::new($parentIdentity)
if(!$parentPrincipal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Hosted disposable admin parent required for synthetic ordinary account creation'}
$utf8=[Text.UTF8Encoding]::new($false)
$nonce=[Guid]::NewGuid().ToString('N')
$user='aic'+$nonce.Substring(0,12)
$random=New-Object byte[] 32;$rng=[Security.Cryptography.RandomNumberGenerator]::Create()
try{$rng.GetBytes($random)}finally{$rng.Dispose()}
$secure=ConvertTo-SecureString ([Convert]::ToBase64String($random)+'!aA1') -AsPlainText -Force
$account=New-LocalUser -Name $user -Password $secure -Description 'Disposable ordinary Startup shortcut proof' -AccountNeverExpires
$sid=$account.SID.Value
$cred=[Management.Automation.PSCredential]::new("$env:COMPUTERNAME\$user",$secure);$secure=$null
$users=Get-LocalGroup -SID ([Security.Principal.SecurityIdentifier]::new('S-1-5-32-545'))
if(-not(Get-LocalGroupMember -Group $users.Name|Where-Object {$_.SID.Value -ceq $sid})){Add-LocalGroupMember -Group $users.Name -Member $account}
if(Get-LocalGroupMember -SID 'S-1-5-32-544'|Where-Object {$_.SID.Value -ceq $sid}){throw 'Unexpected admin membership'}
$base=Join-Path "$env:SystemDrive\" ('aic-startup-link-'+$nonce)
$prefix=Join-Path $base 'installed'
$canonical='\\?\'+$prefix
$hash=[Security.Cryptography.SHA256]::Create()
try{$taskId=[BitConverter]::ToString($hash.ComputeHash([Text.Encoding]::UTF8.GetBytes($sid+'|'+$canonical))).Replace('-','').Substring(0,24)}finally{$hash.Dispose()}
$taskName='AI-Commander-Boot-'+$taskId
$svc=New-Object -ComObject Schedule.Service;$svc.Connect();$folder=$svc.GetFolder('\')
function Assert([bool]$ok,[string]$label){if(!$ok){throw $label};Write-Output ('PASS '+$label)}
function ExactTask([string]$name){try{return $folder.GetTask($name)}catch{if($_.Exception.HResult -ne -2147024894){throw};return $null}}
function WaitPath([string]$path,[int]$seconds){
    $end=[DateTime]::UtcNow.AddSeconds($seconds)
    do{if(Test-Path -LiteralPath $path){return};Start-Sleep -Milliseconds 200}while([DateTime]::UtcNow -lt $end)
    throw "Timed out waiting for $([IO.Path]::GetFileName($path))"
}
$mock=$null;$failure=$null;$workerProcess=$null
try{
    Assert (-not(ExactTask $taskName)) 'exact disposable task absent'
    New-Item -ItemType Directory -Path $base|Out-Null
    & icacls.exe $base /grant "*$($sid):(OI)(CI)M"|Out-Null
    if($LASTEXITCODE -ne 0){throw 'Disposable test working path ACL failed'}
    [IO.File]::WriteAllText((Join-Path $base 'standard-sentinel.txt'),'SYNTHETIC BOOT READ',$utf8)
    $mockDir=Join-Path $base 'mock';New-Item -ItemType Directory -Path $mockDir|Out-Null
    $mockSource=(Resolve-Path 'tests/windows_os_user_scheduler_mock.py').Path
    $python=(Get-Command python.exe).Source
    $mock=Start-Process -FilePath $python -ArgumentList @('-u',('"{0}"' -f $mockSource),('"{0}"' -f $mockDir)) -RedirectStandardOutput (Join-Path $mockDir 'stdout') -RedirectStandardError (Join-Path $mockDir 'stderr') -PassThru
    $null=$mock.Handle;WaitPath (Join-Path $mockDir 'ready.json') 20
    $r=Get-Content -LiteralPath (Join-Path $mockDir 'ready.json') -Raw|ConvertFrom-Json
    $origin=([Uri]$r.origin).GetLeftPart([UriPartial]::Authority)
    Assert ($origin -cmatch '^http://127\.0\.0\.1:[0-9]+$') 'exact synthetic loopback relay'
    $artifact=Join-Path $base 'agent.exe';Copy-Item -LiteralPath (Resolve-Path $Agent).Path -Destination $artifact
    $artifactHash=(Get-FileHash -LiteralPath $artifact -Algorithm SHA256).Hash.ToLowerInvariant()
    $len=(Get-Item -LiteralPath $artifact).Length
    $raw=[IO.File]::ReadAllText((Resolve-Path 'scripts/windows-os-user-repair-startup-candidate.ps1').Path)
    # Test-only fixture substitutes exact approved synthetic compiled image,
    # known test relay and unique installation path; no product override.
    $subs=@(
        @("AgentSha='0660218a32f72a7db08bac8310797d0cf19bb41c3b734fa6ee3d993c6389d01d'","AgentSha='$artifactHash'"),
        @("AgentLength=10805760","AgentLength=$len"),
        @("Relay='https://ai-commander.hcsi.cc'","Relay='$origin'"),
        @('$prefix=FixedPath (Join-Path $local ''ai-commander'')',('$prefix=FixedPath '''+$prefix+''''))
    )
    foreach($sub in $subs){Assert (([regex]::Matches($raw,[regex]::Escape($sub[0]))).Count -eq 1) 'exact fixture substitution boundary';$raw=$raw.Replace($sub[0],$sub[1])}
    [IO.File]::WriteAllText((Join-Path $base 'repair.ps1'),$raw,$utf8)
    $worker=@'
$ErrorActionPreference='Stop'
$base='__BASE__'
$prefix='__PREFIX__'
$sid='__SID__'
$artifactHash='__HASH__'
$origin='__ORIGIN__'
$taskName='__TASK__'
$linkPath=$null;$linkHash=$null
try{
    $id=[Security.Principal.WindowsIdentity]::GetCurrent()
    $p=[Security.Principal.WindowsPrincipal]::new($id)
    if($id.User.Value -cne $sid -or $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Worker did not start as exact ordinary user'}
    # Read-only current native token info: inspect actual non-elevated token, not just SID.
    Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class TestToken {
 [DllImport("advapi32.dll",SetLastError=true)] static extern bool GetTokenInformation(IntPtr token,int cls,out int value,int size,out int used);
 public static int Int32Info(IntPtr token,int cls) { int v,n;if(!GetTokenInformation(token,cls,out v,4,out n))throw new System.ComponentModel.Win32Exception();return v; }
}
"@
    if([TestToken]::Int32Info($id.Token,20) -ne 0){throw 'Actual ordinary test token is elevated'}
    Write-Output 'PASS exact genuine ordinary account token, not elevated'
    $cwd=[Environment]::GetFolderPath('UserProfile')
    # Only create the known Startup directory for this disposable test user
    # if the fresh synthetic profile did not yet initialize it.
    $startup=[Environment]::GetFolderPath('Startup','DoNotVerify')
    if([string]::IsNullOrEmpty($startup) -or -not $startup.StartsWith($cwd+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'Synthetic ordinary Startup known folder unavailable'}
    if(-not(Test-Path -LiteralPath $startup -PathType Container)){New-Item -ItemType Directory -Path $startup -Force|Out-Null}
    $linkPath=Join-Path $startup ($taskName.Replace('AI-Commander-Boot-','AI-Commander-Startup-')+'.lnk')
    if(Test-Path -LiteralPath $linkPath){throw 'Synthetic link exists already'}
    $artifact=Join-Path $base 'agent.exe'
    if(Test-Path -LiteralPath $prefix){throw 'Test prefix unexpectedly exists'}
    & $artifact install --prefix $prefix --sha256 $artifactHash --relay $origin --root $cwd --name good --access-mode os-user --confirm-os-user-access --allow-remote-https
    if($LASTEXITCODE -ne 0){throw 'Native installation failed under actual ordinary token'}
    $installed=Join-Path $prefix 'agent.exe'
    & $installed remote --pair-os-user --prefix $prefix
    if($LASTEXITCODE -ne 0){throw 'Native fixture pairing failed'}
    & $installed remote --verify-os-user --prefix $prefix
    if($LASTEXITCODE -ne 0){throw 'Native fixture dormant verify failed'}
    function LocalHash([string]$file){
        $h=[Security.Cryptography.SHA256]::Create()
        try{$f=[IO.File]::Open($file,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read);try{return [BitConverter]::ToString($h.ComputeHash($f)).Replace('-','')}finally{$f.Dispose()}}finally{$h.Dispose()}
    }
    $beforeLaunch=LocalHash (Join-Path $prefix 'launch.json')
    $beforePair=LocalHash (Join-Path $prefix 'os-user-pair.json')
    $env:AIC_REPAIR_FIXTURE_ANSWER='CANCEL'
    $global:RepairPrompts=0
    function Read-Host{param([string]$Prompt);if($Prompt -cne 'Type REPAIR to approve this current-user Startup shortcut'){throw 'Unexpected prompt'};$global:RepairPrompts++;return $env:AIC_REPAIR_FIXTURE_ANSWER}
    $cancelled=$false
    try{& (Join-Path $base 'repair.ps1')}catch{$cancelled=$_.Exception.Message -ceq 'Cancelled; no startup shortcut was created.'}
    if(!$cancelled -or $global:RepairPrompts -ne 1 -or (Test-Path -LiteralPath $linkPath)){throw 'Cancellation boundary failed'}
    $env:AIC_REPAIR_FIXTURE_ANSWER='REPAIR'
    $out=@(& (Join-Path $base 'repair.ps1') 6>&1)
    $out|Write-Output
    if($global:RepairPrompts -ne 2 -or ($out|Out-String) -notmatch 'Startup shortcut launch requested'){throw 'Actual repair did not create/invoke shortcut'}
    $linkHash=LocalHash $linkPath
    $wsh=New-Object -ComObject WScript.Shell;$shortcut=$wsh.CreateShortcut($linkPath)
    if($shortcut.TargetPath -ine $installed -or $shortcut.Arguments -cne ('remote --resume-os-user --prefix "'+$prefix+'"') -or $shortcut.WorkingDirectory -ine $prefix -or $shortcut.WindowStyle -ne 7 -or [IO.File]::GetAccessControl($linkPath).GetOwner([Security.Principal.SecurityIdentifier]).Value -cne $sid){throw 'Actual exact shortcut did not match native action/ordinary owner'}
    Write-Output 'PASS actual current-user shortcut target arguments working dir window style and owner'
    if((LocalHash (Join-Path $prefix 'launch.json')) -cne $beforeLaunch -or (LocalHash (Join-Path $prefix 'os-user-pair.json')) -cne $beforePair){throw 'Existing authorization or pairing changed'}
    $duplicate=$false
    try{& (Join-Path $base 'repair.ps1')}catch{$duplicate=$_.Exception.Message -match 'Exact Startup shortcut already exists'}
    if(!$duplicate -or $global:RepairPrompts -ne 2 -or (LocalHash $linkPath) -cne $linkHash){throw 'Same-account duplicate shortcut was not refused without another prompt'}
    [IO.File]::WriteAllText((Join-Path $base 'worker-ok'),'actual same-account repair succeeded and existing receipts preserved')
    $deadline=[DateTime]::UtcNow.AddSeconds(90)
    do{if(Test-Path -LiteralPath (Join-Path $base 'runtime-stopped')){break};Start-Sleep -Milliseconds 200}while([DateTime]::UtcNow -lt $deadline)
    if(!(Test-Path -LiteralPath (Join-Path $base 'runtime-stopped'))){throw 'No parent exact runtime stopped signal; refuse to remove live installation'}
    if((LocalHash $linkPath) -cne $linkHash){throw 'Exact shortcut changed before owner cleanup'}
    [IO.File]::Delete($linkPath)
    if(Test-Path -LiteralPath $linkPath){throw 'Exact shortcut cleanup failed'}
    Remove-Item -LiteralPath $prefix -Recurse -Force -ErrorAction Stop
    if(Test-Path -LiteralPath $prefix){throw 'Exact owner installation cleanup failed'}
    [IO.File]::WriteAllText((Join-Path $base 'worker-finished'),'exact ordinary owner cleanup succeeded')
}catch{
    [IO.File]::WriteAllText((Join-Path $base 'worker-failure'),$_.Exception.Message)
    if(Test-Path -LiteralPath $prefix){
        $deadline=[DateTime]::UtcNow.AddSeconds(90)
        do{if(Test-Path -LiteralPath (Join-Path $base 'runtime-stopped')){break};Start-Sleep -Milliseconds 200}while([DateTime]::UtcNow -lt $deadline)
        if(Test-Path -LiteralPath (Join-Path $base 'runtime-stopped')){
            if($linkPath -and (Test-Path -LiteralPath $linkPath)){
                if(!$linkHash){
                    $testWsh=New-Object -ComObject WScript.Shell;$actualLink=$testWsh.CreateShortcut($linkPath)
                    if($actualLink.TargetPath -ine (Join-Path $prefix 'agent.exe') -or $actualLink.Arguments -cne ('remote --resume-os-user --prefix "'+$prefix+'"') -or $actualLink.WorkingDirectory -ine $prefix -or [IO.File]::GetAccessControl($linkPath).GetOwner([Security.Principal.SecurityIdentifier]).Value -cne $sid){throw 'Unexpected shortcut retained; no broad cleanup'}
                    $linkHash=LocalHash $linkPath
                }
                if((LocalHash $linkPath) -cne $linkHash){throw 'Unexpected shortcut retained; no broad cleanup'}
                [IO.File]::Delete($linkPath)
            }
            Remove-Item -LiteralPath $prefix -Recurse -Force -ErrorAction Stop
        }
    }
    exit 1
}
'@
    $worker=$worker.Replace('__BASE__',$base).Replace('__PREFIX__',$prefix).Replace('__SID__',$sid).Replace('__HASH__',$artifactHash).Replace('__ORIGIN__',$origin).Replace('__TASK__',$taskName)
    $workerPath=Join-Path $base 'worker.ps1';[IO.File]::WriteAllText($workerPath,$worker,[Text.UTF8Encoding]::new($true))
    $tokens=$null;$errors=$null;[Management.Automation.Language.Parser]::ParseFile($workerPath,[ref]$tokens,[ref]$errors)|Out-Null
    Assert ($errors.Count -eq 0) 'exact fixture worker PS5 syntax'
    $powershell=[IO.Path]::Combine([Environment]::GetFolderPath('System'),'WindowsPowerShell\v1.0\powershell.exe')
    $workerProcess=Start-Process -FilePath $powershell -ArgumentList @('-NoProfile','-NonInteractive','-File',('"{0}"' -f $workerPath)) -Credential $cred -LoadUserProfile -WorkingDirectory $base -RedirectStandardOutput (Join-Path $base 'worker.log') -RedirectStandardError (Join-Path $base 'worker.err') -PassThru
    $null=$workerProcess.Handle
    $deadline=[DateTime]::UtcNow.AddSeconds(55)
    do{
        if(Test-Path -LiteralPath (Join-Path $base 'worker-failure')){throw ('Actual ordinary fixture failed: '+[IO.File]::ReadAllText((Join-Path $base 'worker-failure')))}
        if(Test-Path -LiteralPath (Join-Path $base 'worker-ok')){break}
        Start-Sleep -Milliseconds 200
    }while([DateTime]::UtcNow -lt $deadline)
    Assert (Test-Path -LiteralPath (Join-Path $base 'worker-ok')) 'actual genuine ordinary token repair ran; no synthetic emulation'
    WaitPath (Join-Path $mockDir 'resume-ready') 30
    Assert (-not(ExactTask $taskName)) 'no scheduled task registered by shortcut repair'
    $runtimes=@(Get-CimInstance Win32_Process -Filter "Name='agent.exe'"|Where-Object {$_.ExecutablePath -ieq (Join-Path $prefix 'agent.exe') -or $_.ExecutablePath -ceq ($canonical+'\agent.exe')})
    Assert ($runtimes.Count -eq 1) 'one exact installed agent process started via actual shortcut'
    $owner=Invoke-CimMethod -InputObject $runtimes[0] -MethodName GetOwnerSid
    Assert ($owner.Sid -ceq $sid) 'actual shortcut-launched agent exact ordinary SID'
    [IO.File]::WriteAllText((Join-Path $mockDir 'owner-revoke'),'synthetic owner revoke')
    $deadline=[DateTime]::UtcNow.AddSeconds(30)
    do{
        $runtimes=@(Get-CimInstance Win32_Process -Filter "Name='agent.exe'"|Where-Object {$_.ExecutablePath -ieq (Join-Path $prefix 'agent.exe') -or $_.ExecutablePath -ceq ($canonical+'\agent.exe')})
        $stats=Get-Content -LiteralPath (Join-Path $mockDir 'stats.json') -Raw|ConvertFrom-Json
        if($runtimes.Count -eq 0 -and @($stats.runtime[1].frames) -contains 'resume_closed'){break};Start-Sleep -Milliseconds 200
    }while([DateTime]::UtcNow -lt $deadline)
    Assert ($runtimes.Count -eq 0 -and $stats.start -eq 1 -and $stats.poll -eq 2 -and $stats.unexpected -eq 0 -and @($stats.runtime).Count -eq 2 -and $stats.runtime[1].jobs -eq 1 -and @($stats.runtime[1].frames) -contains 'resume_closed') 'actual shortcut native read and owner revoke stopped; no reconnect/re-pair'
    [IO.File]::WriteAllText((Join-Path $base 'runtime-stopped'),'exact ordinary native process stopped')
    WaitPath (Join-Path $base 'worker-finished') 30
    Assert (-not(Test-Path -LiteralPath $prefix)) 'actual owner cleanup'
}catch{$failure=$_.Exception.Message;Write-Output ('FAIL '+$failure)}
finally{
    if($mockDir -and (Test-Path -LiteralPath $mockDir) -and -not(Test-Path -LiteralPath (Join-Path $mockDir 'owner-revoke'))){[IO.File]::WriteAllText((Join-Path $mockDir 'owner-revoke'),'synthetic owner revoke')}
    # No scheduled task is created by this product. If one appeared, fail
    # rather than deleting it. Wait only for the exact fixture process.
    if(ExactTask $taskName){$failure='Unexpected exact scheduled task; no removal attempted'}
    $deadline=[DateTime]::UtcNow.AddSeconds(30)
    do{
        $runtimes=@(Get-CimInstance Win32_Process -Filter "Name='agent.exe'"|Where-Object {$_.ExecutablePath -ieq (Join-Path $prefix 'agent.exe') -or $_.ExecutablePath -ceq ($canonical+'\agent.exe')})
        if($runtimes.Count -eq 0){break};Start-Sleep -Milliseconds 200
    }while([DateTime]::UtcNow -lt $deadline)
    if($runtimes.Count -ne 0){$failure='Exact fixture native process still present; no force stop';Write-Warning $failure}
    if($mock -and -not $mock.HasExited){$mock.Kill();[void]$mock.WaitForExit(10000)}
    if(Test-Path -LiteralPath (Join-Path $base 'worker.log')){Get-Content -LiteralPath (Join-Path $base 'worker.log')}
    if($mockDir -and (Test-Path -LiteralPath (Join-Path $mockDir 'stats.json'))){Get-Content -LiteralPath (Join-Path $mockDir 'stats.json')}
    if($runtimes.Count -eq 0 -and -not(ExactTask $taskName) -and (Test-Path -LiteralPath $base) -and -not(Test-Path -LiteralPath (Join-Path $base 'runtime-stopped'))){[IO.File]::WriteAllText((Join-Path $base 'runtime-stopped'),'exact runtime absent')}
    if($workerProcess -and -not $workerProcess.HasExited){if(-not $workerProcess.WaitForExit(35000)){$failure='Exact ordinary worker still active; no force stop'}}
    if(Test-Path -LiteralPath (Join-Path $base 'worker.err')){Get-Content -LiteralPath (Join-Path $base 'worker.err')}
    if($workerProcess -and -not $workerProcess.HasExited){throw 'Exact ordinary worker active; retain fixture rather than removing its account'}
    if($workerProcess){$workerProcess.Dispose()}
    $profile=Get-CimInstance Win32_UserProfile -Filter "SID='$sid'"
    if($profile){
        if($profile.Loaded -or $profile.Special){Write-Warning 'Exact synthetic profile retained/loaded; no force unload';$failure='synthetic profile retained'}
        else{try{$profile|Remove-CimInstance -ErrorAction Stop}catch{$failure='Exact profile cleanup refused'}}
    }
    Remove-LocalUser -SID ([Security.Principal.SecurityIdentifier]::new($sid)) -ErrorAction Stop
    if(Get-LocalUser -SID ([Security.Principal.SecurityIdentifier]::new($sid)) -ErrorAction SilentlyContinue){$failure='Exact synthetic account retained'}
    if($runtimes.Count -eq 0 -and -not(ExactTask $taskName) -and -not(Test-Path -LiteralPath $prefix) -and (Test-Path -LiteralPath $base)){Remove-Item -LiteralPath $base -Recurse -Force}
    if(Test-Path -LiteralPath $base){$failure='Exact disposable fixture retained; no broad cleanup'}
}
if($failure){throw $failure}
