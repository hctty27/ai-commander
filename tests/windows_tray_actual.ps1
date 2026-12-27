param([Parameter(Mandatory=$true)][string]$Agent,[Parameter(Mandatory=$true)][string]$Tray)
$ErrorActionPreference='Stop'
if(-not $env:GITHUB_ACTIONS -or -not $env:RUNNER_TEMP){throw 'disposable hosted Windows runner required'}
$nonce=[Guid]::NewGuid().ToString('N')
$fixture=Join-Path "$env:SystemDrive\" ("aic-win-visible-tray-"+$nonce)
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
    $account=New-LocalUser -Name $userName -Password $pw -AccountNeverExpires -Description 'Disposable visible tray proof'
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
    $traySource=(Resolve-Path -LiteralPath $Tray).Path
    $trayCopy=Join-Path $fixture 'agent-tray.exe';Copy-Item -LiteralPath $traySource -Destination $trayCopy
    Check ((Get-FileHash -LiteralPath $traySource -Algorithm SHA256).Hash -ceq (Get-FileHash -LiteralPath $trayCopy -Algorithm SHA256).Hash) 'exact actual GUI executable copied'
    # Assert PE GUI subsystem rather than relying on a minimized console.
    $pe=[IO.File]::ReadAllBytes($trayCopy);$off=[BitConverter]::ToInt32($pe,0x3c)
    Check ($off -gt 0 -and $off+24+70 -lt $pe.Length -and [BitConverter]::ToUInt16($pe,$off+24+68) -eq 2) 'actual tray PE Windows GUI subsystem (no console executable)'
    $mockDir=Join-Path $fixture 'mock'
    $mockScript=(Resolve-Path -LiteralPath 'tests/windows_gui_stop_mock.py').Path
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
$script:pairToken='';$activeCore=$null;$trayProcess=$null;$trayWindow=[IntPtr]::Zero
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
    $tray=Join-Path $prefix 'agent-tray.exe'
    Copy-Item -LiteralPath (Join-Path $lab 'agent-tray.exe') -Destination $tray
    Check ((Get-FileHash -LiteralPath $tray -Algorithm SHA256).Hash -ceq (Get-FileHash -LiteralPath (Join-Path $lab 'agent-tray.exe') -Algorithm SHA256).Hash) 'exact installed GUI sibling'
    Add-Type -TypeDefinition @"
using System;
using System.Text;
using System.Runtime.InteropServices;
public static class TrayUiFixture {
 delegate bool EnumProc(IntPtr hwnd, IntPtr data);
 [DllImport("user32.dll")] static extern bool EnumWindows(EnumProc callback,IntPtr data);
 [DllImport("user32.dll")] static extern bool EnumChildWindows(IntPtr parent,EnumProc callback,IntPtr data);
 [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern int GetWindowTextW(IntPtr hwnd,StringBuilder text,int size);
 [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern int GetClassNameW(IntPtr hwnd,StringBuilder text,int size);
 [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr hwnd,out uint pid);
 [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr hwnd);
 [DllImport("user32.dll")] public static extern bool PostMessageW(IntPtr hwnd,uint message,IntPtr wp,IntPtr lp);
 static string Text(IntPtr hwnd){var text=new StringBuilder(1024);GetWindowTextW(hwnd,text,text.Capacity);return text.ToString();}
 public static IntPtr Find(uint pid,string title,string klass){
  IntPtr found=IntPtr.Zero;
  EnumWindows(delegate(IntPtr hwnd,IntPtr data){
   uint actual;GetWindowThreadProcessId(hwnd,out actual);
   if(actual!=pid||Text(hwnd)!=title)return true;
   if(klass!=null){var name=new StringBuilder(128);GetClassNameW(hwnd,name,name.Capacity);if(name.ToString()!=klass)return true;}
   found=hwnd;return false;
  },IntPtr.Zero);return found;
 }
 public static string Children(IntPtr parent){
  var text=new StringBuilder();
  EnumChildWindows(parent,delegate(IntPtr hwnd,IntPtr data){text.AppendLine(Text(hwnd));return true;},IntPtr.Zero);
  return text.ToString();
 }
}
"@
    $trayOut=Join-Path $lab 'tray.stdout';$trayErr=Join-Path $lab 'tray.stderr'
    $trayProcess=Start-Process -FilePath $tray -ArgumentList @('--prefix',('"{0}"' -f $prefix)) -RedirectStandardOutput $trayOut -RedirectStandardError $trayErr -PassThru
    $null=$trayProcess.Handle
    $marker=Join-Path $lab 'mock\stdin-stop.marker'
    $until=[DateTime]::UtcNow.AddSeconds(25)
    while(-not(Test-Path -LiteralPath $marker)){
        $failureDialog=[TrayUiFixture]::Find($trayProcess.Id,'AI Commander',$null)
        if($failureDialog -ne [IntPtr]::Zero -and [TrayUiFixture]::IsWindowVisible($failureDialog)){
            $text=[TrayUiFixture]::Children($failureDialog)
            [void][TrayUiFixture]::PostMessageW($failureDialog,0x10,[IntPtr]::Zero,[IntPtr]::Zero)
            throw ('Actual visible tray failure: '+$text)
        }
        if($trayProcess.HasExited -or [DateTime]::UtcNow -ge $until){
            Write-Output ('TRAY_DIAG hasExited='+$trayProcess.HasExited)
            if($trayProcess.HasExited){Write-Output ('TRAY_DIAG exit='+$trayProcess.ExitCode)}
            if(Test-Path -LiteralPath $trayErr){Get-Content -LiteralPath $trayErr|Where-Object {$_ -cmatch '^AIC_TRAY_(STAGE|FAILURE_STAGE)=[0-9]{2}$|^AIC_TRAY_STATUS_WRITE_REFUSED$'}}
            $statusFile=Join-Path $prefix 'tray-status.txt'
            if(Test-Path -LiteralPath $statusFile){Get-Content -LiteralPath $statusFile|Where-Object {$_ -cmatch '^AIC_TRAY_STATUS_V1$|^stage=[0-9]{2}$|^state=[0-5]$'}}
            throw 'Actual visible notification controller did not establish native readiness'
        }
        Start-Sleep -Milliseconds 100
    }
    $statusFile=Join-Path $prefix 'tray-status.txt'
    $deadline=[DateTime]::UtcNow.AddSeconds(3)
    do{if((Test-Path -LiteralPath $statusFile) -and ([IO.File]::ReadAllText($statusFile) -ceq "AIC_TRAY_STATUS_V1`nstage=19`nstate=1`n")){break};Start-Sleep -Milliseconds 100}while([DateTime]::UtcNow -lt $deadline)
    Check ([IO.File]::ReadAllText($statusFile) -ceq "AIC_TRAY_STATUS_V1`nstage=19`nstate=1`n") 'actual bounded native-ready status record'
    Private $statusFile
    $trayWindow=[TrayUiFixture]::Find($trayProcess.Id,'AI Commander tray','AICommanderVisibleTrayWindow')
    Check ($trayWindow -ne [IntPtr]::Zero) 'actual notification controller window belongs to exact GUI process'
    $children=@(Get-CimInstance Win32_Process -Filter "Name='agent.exe'"|Where-Object {$_.ParentProcessId -eq $trayProcess.Id -and ($_.ExecutablePath -ieq $binary -or $_.ExecutablePath -ceq ('\\?\'+$binary))})
    Check ($children.Count -eq 1 -and $children[0].CommandLine -match '--stop-on-stdin') 'actual exactly one owned no-console native child using pipe-stop flag'
    $who=Invoke-CimMethod -InputObject $children[0] -MethodName GetOwnerSid
    Check ($who.Sid -ceq $sid) 'actual child launched under exact ordinary SID'
    $nativeProcess=Get-Process -Id $children[0].ProcessId
    Check ($nativeProcess.MainWindowHandle -eq [IntPtr]::Zero) 'actual native child has no visible main console window'
    # Exercise the actual user-visible Status action via the same local
    # window message emitted by its context menu. No network test control.
    Check ([TrayUiFixture]::PostMessageW($trayWindow,0x111,[IntPtr]1,[IntPtr]::Zero)) 'actual tray Status action sent'
    $until=[DateTime]::UtcNow.AddSeconds(5);$dialog=[IntPtr]::Zero
    do{$dialog=[TrayUiFixture]::Find($trayProcess.Id,'AI Commander status',$null);if($dialog -ne [IntPtr]::Zero){break};Start-Sleep -Milliseconds 50}while([DateTime]::UtcNow -lt $until)
    Check ($dialog -ne [IntPtr]::Zero -and [TrayUiFixture]::IsWindowVisible($dialog) -and [TrayUiFixture]::Children($dialog).Contains('Native session ready')) 'actual visible status dialog reflects authenticated native readiness'
    [void][TrayUiFixture]::PostMessageW($dialog,0x10,[IntPtr]::Zero,[IntPtr]::Zero)
    # A second launch is refused before another child starts. Its visible
    # error window is closed normally by this exact local fixture.
    $duplicate=Start-Process -FilePath $tray -ArgumentList @('--prefix',('"{0}"' -f $prefix)) -PassThru
    $null=$duplicate.Handle;$until=[DateTime]::UtcNow.AddSeconds(5)
    do{
        $msg=[TrayUiFixture]::Find($duplicate.Id,'AI Commander',$null)
        if($msg -ne [IntPtr]::Zero){[void][TrayUiFixture]::PostMessageW($msg,0x10,[IntPtr]::Zero,[IntPtr]::Zero);break}
        if($duplicate.HasExited){break}
        Start-Sleep -Milliseconds 100
    }while([DateTime]::UtcNow -lt $until)
    Check ($duplicate.WaitForExit(5000) -and $duplicate.ExitCode -ne 0) 'duplicate visible tray refused rather than spawning another agent'
    Check (@(Get-CimInstance Win32_Process -Filter "Name='agent.exe'"|Where-Object {$_.ExecutablePath -ieq $binary -or $_.ExecutablePath -ceq ('\\?\'+$binary)}).Count -eq 1) 'one exact native child after duplicate attempt'
    Check ([TrayUiFixture]::PostMessageW($trayWindow,0x111,[IntPtr]2,[IntPtr]::Zero)) 'actual local tray Exit action sent'
    Check ($trayProcess.WaitForExit(15000) -and $trayProcess.ExitCode -eq 0) 'actual visible tray Exit waits for graceful native stop'
    Check ([IO.File]::ReadAllText($statusFile) -ceq "AIC_TRAY_STATUS_V1`nstage=19`nstate=4`n") 'actual bounded local stopped status'
    $stats=Get-Content -LiteralPath (Join-Path $lab 'mock\stats.json') -Raw|ConvertFrom-Json
    $ownedPid=@($stats.pids_cleanup)[-1]
    Check (-not(Get-Process -Id $ownedPid -ErrorAction SilentlyContinue)) 'actual native owned terminal process cleaned on tray Exit'
    Check (-not(Get-Process -Id $children[0].ProcessId -ErrorAction SilentlyContinue)) 'exact native agent exited with tray'
    Check ([IO.File]::ReadAllText($record) -ceq $pairRaw -and [IO.File]::ReadAllText($launch) -ceq $launchRaw) 'native full runtime receipt and grant unchanged'
    Check ([IO.File]::GetLastWriteTimeUtc($record) -eq $recordTime -and [IO.File]::GetAccessControl($record).Sddl -eq $recordAcl) 'record timestamp and ACL exact'
    Check ([IO.File]::GetLastWriteTimeUtc($launch) -eq $launchTime -and [IO.File]::GetAccessControl($launch).Sddl -eq $launchAcl) 'launch range lock did not alter timestamp or ACL'
    Check (@([IO.Directory]::GetFileSystemEntries($prefix)).Count -eq 5) 'only agent, tray, launch, pair and bounded status; no private lock/state files'
    Check ((Get-FileHash -LiteralPath $binary -Algorithm SHA256).Hash.ToLowerInvariant() -eq $hash) 'installed native binary unchanged'
    $stats=Get-Content -LiteralPath (Join-Path $lab 'mock\stats.json') -Raw|ConvertFrom-Json
    foreach($ownedPid in @($stats.pids_cleanup)){
        $until=[DateTime]::UtcNow.AddSeconds(4)
        while((Get-Process -Id $ownedPid -ErrorAction SilentlyContinue) -and [DateTime]::UtcNow -lt $until){Start-Sleep -Milliseconds 100}
        Check (-not(Get-Process -Id $ownedPid -ErrorAction SilentlyContinue)) 'actual previously owned Windows child cleaned after mismatch/revocation'
    }
    Write-Output 'PASS actual visible GUI tray status and local Exit cleanup'
}finally{
    if($trayProcess -and -not $trayProcess.HasExited){
        $window=[TrayUiFixture]::Find($trayProcess.Id,'AI Commander tray','AICommanderVisibleTrayWindow')
        if($window -ne [IntPtr]::Zero){[void][TrayUiFixture]::PostMessageW($window,0x111,[IntPtr]2,[IntPtr]::Zero)}
        $dialog=[TrayUiFixture]::Find($trayProcess.Id,'AI Commander',$null)
        if($dialog -ne [IntPtr]::Zero){[void][TrayUiFixture]::PostMessageW($dialog,0x10,[IntPtr]::Zero,[IntPtr]::Zero)}
        if(-not $trayProcess.WaitForExit(15000)){throw 'Exact visible tray still running; no force-stop or installation deletion'}
    }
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
    Check ($child.ExitCode -eq 0 -and (Get-Content -LiteralPath $stdout) -ccontains 'PASS actual visible GUI tray status and local Exit cleanup') 'actual standard-account runtime worker successful'
    $stats=Get-Content -LiteralPath (Join-Path $mockDir 'stats.json') -Raw|ConvertFrom-Json
    Check ($stats.start -eq 1 -and $stats.poll -eq 2 -and $stats.unexpected -eq 0) 'exact loopback pair/PKCE expected counts'
    Check (@($stats.scenarios).Count -eq 1 -and @($stats.scenarios|Where-Object {$_.closed -and @($_.frames).Count -eq 6 -and $_.jobs -eq 2}).Count -eq 1) 'exact one visible tray actual native session and owned terminal cleanup; no reconnect'
    Check ((Get-FileHash -LiteralPath $deniedFile -Algorithm SHA256).Hash -ceq $deniedHash -and ([IO.File]::GetAccessControl($deniedFile)).GetSecurityDescriptorSddlForm(([Security.AccessControl.AccessControlSections]::Access -bor [Security.AccessControl.AccessControlSections]::Owner -bor [Security.AccessControl.AccessControlSections]::Group)) -ceq $deniedAcl) 'denied fixture exact bytes and ACL unchanged'
    Check ([IO.File]::ReadAllText((Join-Path $sibling 'outside.txt')) -ceq 'SIBLING') 'actual sibling untouched'
}catch{$failure=$_.Exception.Message}
finally{
    if($mockProc -and -not $mockProc.HasExited){$mockProc.Kill();[void]$mockProc.WaitForExit(5000)}
    if($child -and -not $child.HasExited){throw 'Exact ordinary fixture still running; no force cleanup'}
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
