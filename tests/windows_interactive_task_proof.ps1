param()
$ErrorActionPreference = 'Stop'
if (-not $env:GITHUB_ACTIONS -or -not $env:RUNNER_TEMP) { throw 'Disposable CI only' }
$nonce=[Guid]::NewGuid().ToString('N')
$fixture=Join-Path "$env:SystemDrive\" ("aic-task-proof-"+$nonce)
$userName="aic"+$nonce.Substring(0,12)
$taskName="AIC-Synthetic-"+$nonce
$report=Join-Path $fixture 'report.txt'
$child=$null; $cred=$null; $sid=$null; $local=$null; $failure=$null
function Assert([bool]$ok,[string]$label) { if(-not $ok){throw $label}; Write-Output ("PASS "+$label) }
try {
    New-Item -ItemType Directory -Path $fixture | Out-Null
    $secret=[Convert]::ToBase64String([Guid]::NewGuid().ToByteArray())+'aA9!'
    $secure=ConvertTo-SecureString $secret -AsPlainText -Force; $secret=$null
    $local=New-LocalUser -Name $userName -Password $secure -Description 'Disposable AIC native scheduler proof' -AccountNeverExpires
    $sid=$local.SID.Value
    $users=Get-LocalGroup -SID ([Security.Principal.SecurityIdentifier]::new('S-1-5-32-545'))
    if(-not (Get-LocalGroupMember -Group $users.Name | Where-Object {$_.SID.Value -eq $sid})) { Add-LocalGroupMember -Group $users.Name -Member $local }
    $admins=Get-LocalGroup -SID ([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
    Assert (-not (Get-LocalGroupMember -Group $admins.Name | Where-Object {$_.SID.Value -eq $sid})) 'disposable account not administrator'
    $cred=[Management.Automation.PSCredential]::new("$env:COMPUTERNAME\$userName",$secure);$secure=$null
    & icacls.exe $fixture /grant ("*$sid"+':(OI)(CI)M') | Out-Null
    if($LASTEXITCODE -ne 0){throw 'fixture ACL grant failed'}
    $payload=@'
param([string]$Marker,[string]$ExpectedSid,[string]$ExactArgument)
$ErrorActionPreference='Stop'
$id=[Security.Principal.WindowsIdentity]::GetCurrent()
$p=[Security.Principal.WindowsPrincipal]::new($id)
$obj=@{sid=$id.User.Value;admin=$p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator);argument=$ExactArgument;pid=$PID;session=[Diagnostics.Process]::GetCurrentProcess().SessionId}
[IO.File]::WriteAllText($Marker,($obj|ConvertTo-Json -Compress))
# No network, subprocess, or private data; parent owns exact synthetic task.
Start-Sleep -Seconds 45
'@
    $payloadPath=Join-Path $fixture 'synthetic payload.ps1'
    [IO.File]::WriteAllText($payloadPath,$payload,[Text.UTF8Encoding]::new($true))
    $script=@'
$ErrorActionPreference='Stop'
$base='__BASE__'
$expected='__SID__'
$name='__TASK__'
$report=Join-Path $base 'report.txt'
$marker=Join-Path $base 'marker.json'
$folder=$null;$registered=$null;$owned=$false;$failed=$false
function Log([string]$s){Add-Content -LiteralPath $report -Value $s}
function Check([bool]$ok,[string]$label){if(-not $ok){throw $label};Log ("PASS "+$label)}
function HResult($errorRecord){return ('0x{0:X8}' -f ([uint32]([int64]$errorRecord.Exception.HResult -band 0xffffffffL)))}
function Wait-State($task,[int]$desired,[int]$seconds){
    $end=[DateTime]::UtcNow.AddSeconds($seconds)
    while([DateTime]::UtcNow -lt $end){if($task.State -eq $desired){return $true};Start-Sleep -Milliseconds 250}
    return ($task.State -eq $desired)
}
function Start-And-Verify($task,[string]$label){
    if(Test-Path -LiteralPath $marker){Remove-Item -LiteralPath $marker -Force}
    try { $instance=$task.Run($null) } catch {
        $hr=HResult $_
        Log ("OBSERVATION Run HRESULT "+$hr+" "+$_.Exception.Message)
        if($hr -eq '0x80041320'){return $false}
        throw
    }
    $end=[DateTime]::UtcNow.AddSeconds(15)
    while(-not (Test-Path -LiteralPath $marker) -and [DateTime]::UtcNow -lt $end){Start-Sleep -Milliseconds 250}
    if(-not (Test-Path -LiteralPath $marker)){
        $raw=('0x{0:X8}' -f ([uint32]([int64]$task.LastTaskResult -band 0xffffffffL)))
        Log ("OBSERVATION no synthetic process marker; task state="+$task.State+" result="+$raw)
        if($raw -eq '0x80041320'){return $false}
        throw 'Task scheduler did not produce actual launch evidence or documented not logged-on result'
    }
    $data=Get-Content -LiteralPath $marker -Raw | ConvertFrom-Json
    Check ($data.sid -eq $expected -and -not $data.admin -and $data.argument -ceq 'synthetic argument with spaces') ($label+' exact arguments and actual least-privilege owner token')
    Check ($task.State -eq 4) ($label+' Task Scheduler Running state')
    Check ($null -ne $instance -and $instance.State -eq 4) ($label+' actual running instance')
    $task.Stop(0)
    Check (Wait-State $task 3 15) ($label+' Stop returns Ready')
    $proc=Get-Process -Id ([int]$data.pid) -ErrorAction SilentlyContinue
    Check ($null -eq $proc -or $proc.HasExited) ($label+' exact synthetic payload stopped')
    return $true
}
try{
    $identity=[Security.Principal.WindowsIdentity]::GetCurrent()
    $principal=[Security.Principal.WindowsPrincipal]::new($identity)
    Check ($identity.User.Value -eq $expected -and -not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) 'actual normal standard account token'
    $scheduler=New-Object -ComObject 'Schedule.Service';$scheduler.Connect()
    $folder=$scheduler.GetFolder('\')
    $definition=$scheduler.NewTask(0)
    $definition.RegistrationInfo.Description='Synthetic AIC scheduler proof, no persistence'
    $definition.Principal.UserId=$expected
    $definition.Principal.LogonType=3
    $definition.Principal.RunLevel=0
    $definition.Settings.Enabled=$true
    $definition.Settings.AllowDemandStart=$true
    $definition.Settings.ExecutionTimeLimit='PT1M'
    $definition.Settings.MultipleInstances=2
    $definition.Settings.DisallowStartIfOnBatteries=$false
    $definition.Settings.StopIfGoingOnBatteries=$false
    $definition.Settings.StartWhenAvailable=$false
    $action=$definition.Actions.Create(0)
    $command=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $payload=Join-Path $base 'synthetic payload.ps1'
    $arguments=('-NoProfile -NonInteractive -File "{0}" -Marker "{1}" -ExpectedSid "{2}" -ExactArgument "synthetic argument with spaces"' -f $payload,$marker,$expected)
    $action.Path=$command
    $action.Arguments=$arguments
    $action.WorkingDirectory=$base
    # CREATE only; no update of an existing task. Standard own user, logon
    # InteractiveToken, actual null password. SYSTEM for scheduler management
    # and the exact user only. No triggers or automatic background startup.
    $registered=$folder.RegisterTaskDefinition($name,$definition,2,$expected,$null,3,("D:P(A;;GA;;;SY)(A;;GA;;;$expected)"))
    $owned=$true
    Check ($registered.Name -ceq $name) 'actual native own task registration, no password'
    $actual=$folder.GetTask($name)
    $def=$actual.Definition
    $owner=$def.Principal.UserId
    if($owner -ne $expected){$owner=([Security.Principal.NTAccount]::new($owner)).Translate([Security.Principal.SecurityIdentifier]).Value}
    Check ($owner -eq $expected -and $def.Principal.LogonType -eq 3 -and $def.Principal.RunLevel -eq 0) 'registered principal exact owner InteractiveToken least privilege'
    Check ($def.Actions.Count -eq 1 -and $def.Actions.Item(1).Path -ceq $command -and $def.Actions.Item(1).Arguments -ceq $arguments -and $def.Actions.Item(1).WorkingDirectory -ceq $base) 'registered exact direct command arguments and working directory'
    Check ($def.Triggers.Count -eq 0 -and $def.Settings.MultipleInstances -eq 2 -and $def.Settings.RestartCount -eq 0) 'no automatic triggers/restarts; ignore duplicate instances'
    [xml]$xml=$actual.Xml
    $ns=[Xml.XmlNamespaceManager]::new($xml.NameTable)
    $ns.AddNamespace('t','http://schemas.microsoft.com/windows/2004/02/mit/task')
    Check ($null -eq $xml.SelectSingleNode('//t:Password',$ns) -and $xml.SelectSingleNode('//t:LogonType',$ns).InnerText -eq 'InteractiveToken') 'task XML contains no password and explicit interactive token'
    $sd=[Security.AccessControl.RawSecurityDescriptor]::new($actual.GetSecurityDescriptor(4))
    $allowed=@($sd.DiscretionaryAcl | ForEach-Object {$_.SecurityIdentifier.Value} | Sort-Object -Unique)
    Check ($allowed.Count -eq 2 -and $allowed -contains $expected -and $allowed -contains 'S-1-5-18') 'actual task DACL restricted to own standard user and SYSTEM'
    Check ($actual.State -eq 3) 'registered task initially Ready'
    $first=Start-And-Verify $actual 'first start'
    if($first){
        Check (Start-And-Verify $actual 'restart') 'actual restart lifecycle completed'
        Log 'RESULT native interactive task start/status/stop/restart verified'
    } else {
        Log 'LIMITATION native Scheduler says user has not logged on; no start or restart claim'
    }
} catch {
    Log ("FAIL "+$_.Exception.Message)
    $failed=$true
} finally {
    if($owned){
        try{
            if($registered.State -eq 4 -or $registered.State -eq 2){$registered.Stop(0)}
            $folder.DeleteTask($name,0)
            $remaining=$null
            try{$remaining=$folder.GetTask($name)}catch{ if((HResult $_) -notin @('0x80070002','0x8004130F')){throw} }
            Check ($null -eq $remaining) 'same native owner deleted exact synthetic task'
        }catch{Log ('FAIL cleanup '+$_.Exception.Message);$failed=$true}
    }
}
if($failed){exit 1}
exit 0
'@
    $scriptPath=Join-Path $fixture 'standard-proof.ps1'
    [IO.File]::WriteAllText($scriptPath,$script.Replace('__BASE__',$fixture).Replace('__SID__',$sid).Replace('__TASK__',$taskName),[Text.UTF8Encoding]::new($true))
    $child=Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Credential $cred -LoadUserProfile -WorkingDirectory $fixture -ArgumentList @('-NoProfile','-NonInteractive','-File',('"{0}"' -f $scriptPath)) -PassThru
    $null=$child.Handle
    if(-not $child.WaitForExit(90000)){throw 'synthetic standard-account proof exceeded timeout'}
    $child.WaitForExit()
    if(Test-Path -LiteralPath $report){Get-Content -LiteralPath $report}
    Assert ($null -ne $child.ExitCode -and $child.ExitCode -eq 0) 'actual standard-user proof exited zero'
} catch {
    $failure=$_.Exception.Message
    if(Test-Path -LiteralPath $report){Get-Content -LiteralPath $report}
    Write-Output ("FAIL primary: "+$failure)
} finally {
    # Give the original standard owner one final exact-task cleanup; do not
    # change the task DACL or task scheduler policy.
    if($cred -and (Test-Path -LiteralPath $fixture)){
        try{
            if($child -and -not $child.HasExited){Stop-Process -Id $child.Id -Force; $null=$child.WaitForExit(10000)}
            $cleanup=@'
$ErrorActionPreference='Stop'
$s=New-Object -ComObject 'Schedule.Service';$s.Connect();$f=$s.GetFolder('\')
$t=$null
try{$t=$f.GetTask('__TASK__')}catch{if(('{0:X8}' -f ([uint32]([int64]$_.Exception.HResult -band 0xffffffffL))) -notin @('80070002','8004130F')){throw}}
if($t){$t.Stop(0);$f.DeleteTask('__TASK__',0)}
exit 0
'@
            $cp=Join-Path $fixture 'exact-task-cleanup.ps1'
            [IO.File]::WriteAllText($cp,$cleanup.Replace('__TASK__',$taskName),[Text.UTF8Encoding]::new($true))
            $ownerCleanup=Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Credential $cred -LoadUserProfile -WorkingDirectory $fixture -ArgumentList @('-NoProfile','-NonInteractive','-File',('"{0}"' -f $cp)) -PassThru
            $null=$ownerCleanup.Handle
            if(-not $ownerCleanup.WaitForExit(30000)){Stop-Process -Id $ownerCleanup.Id -Force;throw 'exact standard owner cleanup timeout'}
            if($null -eq $ownerCleanup.ExitCode -or $ownerCleanup.ExitCode -ne 0){throw 'exact standard owner cleanup exit failure'}
            Write-Output 'PASS same-owner fallback exact task cleanup'
        }catch{$failure='same-owner exact task cleanup failed: '+$_.Exception.Message;Write-Output $failure}
    }
    # Only the unique synthetic task, not any preexisting or real user task.
    try{
        $svc=New-Object -ComObject 'Schedule.Service';$svc.Connect();$folder=$svc.GetFolder('\')
        $task=$null
        try{$task=$folder.GetTask($taskName)}catch{if(('{0:X8}' -f ([uint32]([int64]$_.Exception.HResult -band 0xffffffffL))) -notin @('80070002','8004130F')){throw}}
        if($task){$task.Stop(0);$folder.DeleteTask($taskName,0)}
        $task=$null;try{$task=$folder.GetTask($taskName)}catch{}
        Assert ($null -eq $task) 'independent runner verification synthetic task absent'
    }catch{$failure='exact synthetic task cleanup failed: '+$_.Exception.Message;Write-Output $failure}
    if($sid){
        Get-CimInstance Win32_Process | ForEach-Object {
            try{if((Invoke-CimMethod -InputObject $_ -MethodName GetOwnerSid -ErrorAction Stop).Sid -eq $sid){Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue}}catch{}
        }
        if(Get-LocalUser -SID ([Security.Principal.SecurityIdentifier]::new($sid)) -ErrorAction SilentlyContinue){Remove-LocalUser -SID ([Security.Principal.SecurityIdentifier]::new($sid))}
        $profile=Get-CimInstance Win32_UserProfile -Filter "SID='$sid'"
        if($profile){Remove-CimInstance -InputObject $profile}
        if((Get-LocalUser -SID ([Security.Principal.SecurityIdentifier]::new($sid)) -ErrorAction SilentlyContinue) -or (Get-CimInstance Win32_UserProfile -Filter "SID='$sid'")){$failure='synthetic account/profile retained'}
        else{Write-Output 'PASS synthetic account and profile absent'}
    }
    if(Test-Path -LiteralPath $fixture){Remove-Item -LiteralPath $fixture -Recurse -Force -ErrorAction SilentlyContinue}
    if(Test-Path -LiteralPath $fixture){$failure='synthetic fixture retained'}else{Write-Output 'PASS synthetic fixture absent'}
}
if($failure){throw $failure}
