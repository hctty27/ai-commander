param([Parameter(Mandatory=$true)][string]$Agent)
$ErrorActionPreference='Stop'
if(-not $env:GITHUB_ACTIONS -or -not $env:RUNNER_TEMP){throw 'disposable hosted Windows runner required'}
$nonce=[Guid]::NewGuid().ToString('N')
$fixture=Join-Path "$env:SystemDrive\" ("aic-win-native-runtime-"+$nonce)
$userName="aic"+$nonce.Substring(0,12)
$account=$null;$sid=$null;$child=$null;$mockProc=$null;$failure=$null
function Check([bool]$ok,[string]$label){if(-not $ok){throw $label};Write-Output ('PASS '+$label)}
$utf8=[Text.UTF8Encoding]::new($false)
try{
    New-Item -ItemType Directory -Path $fixture|Out-Null
    $drive=[IO.DriveInfo]::new($fixture.Substring(0,3))
    Check ($drive.DriveType -eq 'Fixed' -and $drive.DriveFormat -eq 'NTFS') 'actual fixed NTFS fixture'
    $bytes=New-Object byte[] 32;$rng=[Security.Cryptography.RandomNumberGenerator]::Create()
    try{$rng.GetBytes($bytes)}finally{$rng.Dispose()}
    $pw=ConvertTo-SecureString ([Convert]::ToBase64String($bytes)+'!aA1') -AsPlainText -Force
    $account=New-LocalUser -Name $userName -Password $pw -AccountNeverExpires -Description 'Disposable native runtime proof'
    $sid=$account.SID.Value
    $users=Get-LocalGroup -SID ([Security.Principal.SecurityIdentifier]::new('S-1-5-32-545'))
    if(-not(Get-LocalGroupMember -Group $users.Name|Where-Object {$_.SID.Value -eq $sid})){Add-LocalGroupMember -Group $users.Name -Member $account}
    $admins=Get-LocalGroup -SID ([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
    Check (-not(Get-LocalGroupMember -Group $admins.Name|Where-Object {$_.SID.Value -eq $sid})) 'actual fixture ordinary non-admin account'
    $credential=[Management.Automation.PSCredential]::new("$env:COMPUTERNAME\$userName",$pw);$pw=$null
    & icacls.exe $fixture /grant "*${sid}:(OI)(CI)M"|Out-Null
    if($LASTEXITCODE -ne 0){throw 'synthetic ACL grant failed'}
    foreach($name in @('WorkingDirectory','Sibling','Denied','mock')){New-Item -ItemType Directory -Path (Join-Path $fixture $name)|Out-Null}
    $root=Join-Path $fixture 'WorkingDirectory';$sibling=Join-Path $fixture 'Sibling';$denied=Join-Path $fixture 'Denied'
    [IO.File]::WriteAllText((Join-Path $root 'sentinel.txt'),'PRIMARY',$utf8)
    [IO.File]::WriteAllText((Join-Path $sibling 'outside.txt'),'SIBLING',$utf8)
    [IO.File]::WriteAllText((Join-Path $sibling 'visible-search.txt'),"native-search-visible-marker`n",$utf8)
    [IO.File]::WriteAllText((Join-Path $sibling 'ignored-search.txt'),"native-search-visible-marker`n",$utf8)
    [IO.File]::WriteAllText((Join-Path $sibling '.ignore'),"ignored-search.txt`n",$utf8)
    [IO.File]::WriteAllText((Join-Path $root 'unseen.ps1'),"Write-Output 'unseen-ok'`r`n",$utf8)
    [IO.File]::WriteAllText((Join-Path $denied 'sentinel.txt'),'DENIED SYNTHETIC SENTINEL',$utf8)
    & cmd.exe /d /c mklink /J (Join-Path $root 'denied-junction') $denied|Out-Null
    if($LASTEXITCODE -ne 0){throw 'synthetic denied junction failed'}
    & icacls.exe $denied /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' /deny "*${sid}:(OI)(CI)F"|Out-Null
    if($LASTEXITCODE -ne 0){throw 'synthetic denied ACL failed'}
    $deniedFile=Join-Path $denied 'sentinel.txt'
    $deniedHash=(Get-FileHash -LiteralPath $deniedFile -Algorithm SHA256).Hash
    $deniedAcl=([IO.File]::GetAccessControl($deniedFile)).GetSecurityDescriptorSddlForm(([Security.AccessControl.AccessControlSections]::Access -bor [Security.AccessControl.AccessControlSections]::Owner -bor [Security.AccessControl.AccessControlSections]::Group))
    $candidate=(Resolve-Path -LiteralPath $Agent).Path
    $copied=Join-Path $fixture 'agent.exe';Copy-Item -LiteralPath $candidate -Destination $copied
    Check ((Get-FileHash -LiteralPath $candidate -Algorithm SHA256).Hash -ceq (Get-FileHash -LiteralPath $copied -Algorithm SHA256).Hash) 'exact actual native executable copied'
    $mockDir=Join-Path $fixture 'mock'
    $mockScript=(Resolve-Path -LiteralPath 'tests/windows_os_user_runtime_mock.py').Path
    $python=(Get-Command python).Source
    $mockOut=Join-Path $fixture 'mock.out';$mockErr=Join-Path $fixture 'mock.err'
    $mockProc=Start-Process -FilePath $python -ArgumentList @('-u',('"{0}"' -f $mockScript),('"{0}"' -f $mockDir)) -RedirectStandardOutput $mockOut -RedirectStandardError $mockErr -PassThru
    $null=$mockProc.Handle
    $until=[DateTime]::UtcNow.AddSeconds(15)
    while(-not(Test-Path -LiteralPath (Join-Path $mockDir 'ready.json'))){
        if($mockProc.HasExited -or [DateTime]::UtcNow -ge $until){throw 'synthetic loopback relay did not start'}
        Start-Sleep -Milliseconds 100
    }
    $body=@'
$ErrorActionPreference='Stop'
$lab='__FIXTURE__';$sid='__SID__'
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
$principal=[Security.Principal.WindowsPrincipal]::new($identity)
if($identity.User.Value -ne $sid -or $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -or @($identity.Groups|Where-Object {$_.Value -eq 'S-1-5-32-544'}).Count){throw 'unexpected ordinary account token'}
Write-Output 'PASS exact actual Windows standard SID native runtime'
function Check([bool]$ok,[string]$label){if(-not $ok){throw $label};Write-Output ('PASS '+$label)}
$agent=Join-Path $lab 'agent.exe';$root=Join-Path $lab 'WorkingDirectory';$prefix=Join-Path $root 'good'
$denied=Join-Path $lab 'Denied\sentinel.txt'
$blocked=$false
try{$stream=[IO.File]::OpenRead($denied);$stream.Dispose()}catch{if($_.Exception -is [UnauthorizedAccessException] -or $_.Exception.InnerException -is [UnauthorizedAccessException]){$blocked=$true}else{throw}}
Check $blocked 'actual native standard token direct denied file read'
$blocked=$false
try{$stream=[IO.File]::Open($denied,[IO.FileMode]::Open,[IO.FileAccess]::Write);$stream.Dispose()}catch{if($_.Exception -is [UnauthorizedAccessException] -or $_.Exception.InnerException -is [UnauthorizedAccessException]){$blocked=$true}else{throw}}
Check $blocked 'actual native standard token direct denied file write'
$ready=Get-Content -LiteralPath (Join-Path $lab 'mock\ready.json') -Raw|ConvertFrom-Json
$origin=$ready.origin;$hash=(Get-FileHash -LiteralPath $agent -Algorithm SHA256).Hash.ToLowerInvariant()
$script:pairToken='';$activeCore=$null
function Start-Native([string]$binary,[string[]]$argv){
    $tag=[Guid]::NewGuid().ToString('N')
    $stdout=Join-Path $lab ("agent-"+$tag+".stdout");$stderr=Join-Path $lab ("agent-"+$tag+".stderr")
    $quoted=@($argv|ForEach-Object {'"'+$_+'"'})
    $proc=Start-Process -FilePath $binary -ArgumentList $quoted -RedirectStandardOutput $stdout -RedirectStandardError $stderr -PassThru
    $null=$proc.Handle
    return @{Proc=$proc;Stdout=$stdout;Stderr=$stderr}
}
function Finish-Native([hashtable]$run,[bool]$success,[string]$marker='', [int]$timeoutMs=20000){
    $proc=$run.Proc
    if(-not $proc.WaitForExit($timeoutMs)){$proc.Kill();[void]$proc.WaitForExit(5000);throw 'actual native CLI timeout'}
    $proc.WaitForExit()
    $text=(Get-Content -LiteralPath $run.Stdout -Raw)+(Get-Content -LiteralPath $run.Stderr -Raw)
    if($script:pairToken){$text=$text.Replace($script:pairToken,'<synthetic-token-redacted>')}
    Write-Host ("NATIVE CLI exit="+$proc.ExitCode+" "+$text)
    if((($proc.ExitCode -eq 0) -ne $success) -or ($marker -and -not $text.Contains($marker))){throw 'actual native CLI status/marker'}
    if([IO.File]::ReadAllText((Join-Path $root 'sentinel.txt')) -cne 'PRIMARY'){throw 'primary fixture changed'}
    return @{Text=$text}
}
function Invoke-Checked([string]$binary,[string[]]$argv,[bool]$success,[string]$marker='', [int]$timeoutMs=20000){
    $run=Start-Native $binary $argv
    return (Finish-Native $run $success $marker $timeoutMs)
}
function Private([string]$path){
    $acl=[IO.File]::GetAccessControl($path)
    $owner=$acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    $rules=@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
    Check ($owner -eq $sid -and $acl.AreAccessRulesProtected -and $rules.Count -eq 1 -and $rules[0].IdentityReference.Value -eq $sid) 'private ordinary owner ACL'
}
function Digest([string]$value){
    $sha=[Security.Cryptography.SHA256]::Create()
    try{return ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($value)))).Replace('-','').ToLowerInvariant()}
    finally{$sha.Dispose()}
}
try{
    $install=@('install','--prefix',$prefix,'--sha256',$hash,'--relay',$origin,'--root',$root,'--name','good','--access-mode','os-user','--confirm-os-user-access')
    $null=Invoke-Checked $agent $install $true 'Verified dormant OS-user installation'
    $binary=Join-Path $prefix 'agent.exe';$launch=Join-Path $prefix 'launch.json';$record=Join-Path $prefix 'os-user-pair.json'
    $launchRaw=[IO.File]::ReadAllText($launch)
    $launchTime=[IO.File]::GetLastWriteTimeUtc($launch);$launchAcl=[IO.File]::GetAccessControl($launch).Sddl
    $null=Invoke-Checked $binary @('remote','--pair-os-user','--prefix',$prefix) $true
    Private $record
    $pairRaw=[IO.File]::ReadAllText($record);$saved=$pairRaw|ConvertFrom-Json;$cfg=$launchRaw|ConvertFrom-Json
    $script:pairToken=$saved.device_token
    Check ($saved.version -eq 1 -and @($saved.PSObject.Properties).Count -eq 5 -and $saved.device_id -ceq $ready.device_id) 'exact native local record binding'
    Check ((Digest $saved.device_token) -ceq $ready.token_sha256) 'exact synthetic token hash'
    Check (($saved.local_receipt|ConvertTo-Json -Depth 6 -Compress) -ceq ($cfg.os_user_grant|ConvertTo-Json -Depth 6 -Compress)) 'exact native receipt binding'
    Check (($saved.access_grant|ConvertTo-Json -Depth 6 -Compress) -ceq ($ready.grant|ConvertTo-Json -Depth 6 -Compress)) 'exact synthetic grant binding'
    $recordTime=[IO.File]::GetLastWriteTimeUtc($record);$recordAcl=[IO.File]::GetAccessControl($record).Sddl
    $wrong=Invoke-Checked $binary @('remote','--run-os-user','--prefix',$prefix) $false '' 20000
    Check (-not $wrong.Text.Contains('Verified native OS-user runtime ready')) 'wrong grant handshake never reached native ReadyAck'
    $activeCore=Start-Native $binary @('remote','--run-os-user','--prefix',$prefix)
    $readyMarker=Join-Path $lab 'mock\runtime-active.marker'
    $until=[DateTime]::UtcNow.AddSeconds(20)
    while(-not(Test-Path -LiteralPath $readyMarker)){
        if($activeCore.Proc.HasExited){$null=Finish-Native $activeCore $false 'Verified native OS-user runtime ready' 1000;throw 'core exited before lock exclusion proof'}
        if([DateTime]::UtcNow -ge $until){throw 'native core readiness marker timeout'}
        Start-Sleep -Milliseconds 50
    }
    Check (-not $activeCore.Proc.HasExited) 'first actual native runtime still owns local operation'
    $null=Invoke-Checked $binary @('remote','--verify-os-user','--prefix',$prefix) $false 'another process is pairing this dormant installation' 12000
    Write-Output 'PASS concurrent installed same-prefix operation excluded before relay access'
    [IO.File]::WriteAllText((Join-Path $lab 'mock\lock-exclusion.ok'),'confirmed')
    $core=Finish-Native $activeCore $false 'Verified native OS-user runtime ready' 160000
    $activeCore=$null
    $revoked=Invoke-Checked $binary @('remote','--run-os-user','--prefix',$prefix) $true 'Verified native OS-user runtime ready' 40000
    Check ([IO.File]::ReadAllText($record) -ceq $pairRaw -and [IO.File]::ReadAllText($launch) -ceq $launchRaw) 'native full runtime receipt and grant unchanged'
    Check ([IO.File]::GetLastWriteTimeUtc($record) -eq $recordTime -and [IO.File]::GetAccessControl($record).Sddl -eq $recordAcl) 'record timestamp and ACL exact'
    Check ([IO.File]::GetLastWriteTimeUtc($launch) -eq $launchTime -and [IO.File]::GetAccessControl($launch).Sddl -eq $launchAcl) 'launch range lock did not alter timestamp or ACL'
    Check (@([IO.Directory]::GetFileSystemEntries($prefix)).Count -eq 3) 'no retained private lock or state files'
    Check ((Get-FileHash -LiteralPath $binary -Algorithm SHA256).Hash.ToLowerInvariant() -eq $hash) 'installed native binary unchanged'
    $stats=Get-Content -LiteralPath (Join-Path $lab 'mock\stats.json') -Raw|ConvertFrom-Json
    foreach($ownedPid in @($stats.pids_cleanup)){
        $until=[DateTime]::UtcNow.AddSeconds(4)
        while((Get-Process -Id $ownedPid -ErrorAction SilentlyContinue) -and [DateTime]::UtcNow -lt $until){Start-Sleep -Milliseconds 100}
        Check (-not(Get-Process -Id $ownedPid -ErrorAction SilentlyContinue)) 'actual previously owned Windows child cleaned after mismatch/revocation'
    }
    Write-Output 'PASS actual installed Windows native loopback runtime core and cleanup'
}finally{
    if($activeCore -and -not $activeCore.Proc.HasExited){$activeCore.Proc.Kill();[void]$activeCore.Proc.WaitForExit(5000)}
    if(Test-Path -LiteralPath $prefix){Remove-Item -LiteralPath $prefix -Recurse -Force}
    Check (-not(Test-Path -LiteralPath $prefix)) 'synthetic private installation removed'
}
'@
    $script=Join-Path $fixture 'worker.ps1'
    [IO.File]::WriteAllText($script,$body.Replace('__FIXTURE__',$fixture).Replace('__SID__',$sid),[Text.UTF8Encoding]::new($true))
    $tokens=$null;$errors=$null;[Management.Automation.Language.Parser]::ParseFile($script,[ref]$tokens,[ref]$errors)|Out-Null
    if($errors.Count){throw ($errors|Out-String)}
    $stdout=Join-Path $fixture 'worker.out';$stderr=Join-Path $fixture 'worker.err'
    $child=Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Credential $credential -LoadUserProfile -WorkingDirectory $fixture -ArgumentList @('-NoProfile','-NonInteractive','-File',('"{0}"' -f $script)) -RedirectStandardOutput $stdout -RedirectStandardError $stderr -PassThru
    $null=$child.Handle
    if(-not $child.WaitForExit(260000)){throw 'actual standard-account runtime proof deadline'}
    $child.WaitForExit()
    Get-Content -LiteralPath $stdout
    if(Test-Path -LiteralPath $stderr){Get-Content -LiteralPath $stderr}
    Get-Content -LiteralPath $mockOut
    if(Test-Path -LiteralPath $mockErr){Get-Content -LiteralPath $mockErr}
    Check ($child.ExitCode -eq 0 -and (Get-Content -LiteralPath $stdout) -ccontains 'PASS actual installed Windows native loopback runtime core and cleanup') 'actual standard-account runtime worker successful'
    $stats=Get-Content -LiteralPath (Join-Path $mockDir 'stats.json') -Raw|ConvertFrom-Json
    Check ($stats.start -eq 1 -and $stats.poll -eq 2 -and $stats.unexpected -eq 0) 'exact loopback pair/PKCE expected counts'
    Check (@($stats.scenarios).Count -eq 3 -and @($stats.scenarios[0].frames).Count -eq 2 -and @($stats.scenarios[1].frames).Count -eq 6 -and @($stats.scenarios[2].frames).Count -eq 6) 'exact three actual native handshake scenarios and frame counts'
    foreach($tool in @('read_file','read_multiple_files','get_file_info','list_directory','write_file','edit_block','create_directory','move_file','start_process','read_process_output','interact_with_process','list_sessions','force_terminate','kill_process','start_search','get_more_search_results','list_searches','stop_search')){
        Check (@($stats.tools) -ccontains $tool) ("actual typed tool "+$tool)
    }
    Check ((Get-FileHash -LiteralPath $deniedFile -Algorithm SHA256).Hash -ceq $deniedHash -and ([IO.File]::GetAccessControl($deniedFile)).GetSecurityDescriptorSddlForm(([Security.AccessControl.AccessControlSections]::Access -bor [Security.AccessControl.AccessControlSections]::Owner -bor [Security.AccessControl.AccessControlSections]::Group)) -ceq $deniedAcl) 'denied fixture exact bytes and ACL unchanged'
    Check ([IO.File]::ReadAllText((Join-Path $sibling 'outside.txt')) -ceq 'SIBLING' -and [IO.File]::ReadAllText((Join-Path $sibling 'deep\nested\moved.txt')) -ceq 'alpha gamma') 'actual sibling output exact bytes'
}catch{$failure=$_.Exception.Message}
finally{
    if($mockProc -and -not $mockProc.HasExited){$mockProc.Kill();[void]$mockProc.WaitForExit(5000)}
    if($child -and -not $child.HasExited){$child.Kill();[void]$child.WaitForExit(5000)}
    $junction=Join-Path $fixture 'WorkingDirectory\denied-junction'
    if(Test-Path -LiteralPath $junction){& cmd.exe /d /c rmdir $junction|Out-Null;if($LASTEXITCODE -ne 0){throw 'synthetic junction cleanup failed'}}
    if($account){
        Get-CimInstance Win32_UserProfile -Filter "SID='$sid'"|Remove-CimInstance -ErrorAction Stop
        Remove-LocalUser -SID ([Security.Principal.SecurityIdentifier]::new($sid)) -ErrorAction Stop
        Check (-not(Get-LocalUser -SID ([Security.Principal.SecurityIdentifier]::new($sid)) -ErrorAction SilentlyContinue) -and -not(Get-CimInstance Win32_UserProfile -Filter "SID='$sid'")) 'actual disposable Windows account/profile removed'
    }
    if(Test-Path -LiteralPath $fixture){Remove-Item -LiteralPath $fixture -Recurse -Force -ErrorAction Stop}
    Check (-not(Test-Path -LiteralPath $fixture)) 'actual synthetic native fixture removed'
}
if($failure){throw $failure}
