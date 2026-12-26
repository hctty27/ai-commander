# Synthetic native token test only. No product binary, network, remote requests, or real account changes.
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_OS -ne 'Windows') { throw 'Use disposable Windows CI only' }
$tag=[Guid]::NewGuid().ToString('N').Substring(0,12)
$root="C:\aic-bootprobe-$tag"; $user="aicp$tag"; $name="aic-token-$tag"
$reports=Join-Path $root 'reports'; $exe=Join-Path $root 'probe.exe'
$account=$null; $task=$null; $folder=$null; $addedBatchRight=$false
function Check($condition,[string]$label) { if(-not $condition) { throw "FAIL: $label" }; Write-Host "PASS: $label" }
function Report-TaskDiagnostic([string]$path) {
 if($null -ne $task) {
   $fresh=$folder.GetTask($name)
   Write-Host ('Owned task state={0}; last result=0x{1:X8}; last run={2:o}' -f $fresh.State,([int64]$fresh.LastTaskResult -band 0xffffffffL),$fresh.LastRunTime)
 }
 foreach($suffix in @('.entered','.tmp','.error')) {
   $p=$path+$suffix
   if(Test-Path -LiteralPath $p){Write-Host "Owned report $suffix present"; if($suffix -eq '.error'){Write-Host (Get-Content -LiteralPath $p -Raw)}}
 }
}
function Report-OwnedTaskEvents {
 # Only the exact randomly named fixture. Do not enable or change global auditing.
 $logName='Microsoft-Windows-TaskScheduler/Operational'
 try {
   $logInfo=Get-WinEvent -ListLog $logName -ErrorAction Stop
   if(-not $logInfo.IsEnabled){Write-Host 'Task Scheduler Operational log disabled (unchanged)'; return}
   $xpath="*[EventData[Data[@Name='TaskName']='\$name']]"
   $events=Get-WinEvent -LogName $logName -FilterXPath $xpath -MaxEvents 20 -ErrorAction Stop
   foreach($event in $events) {
     $xml=[xml]$event.ToXml()
     $codes=@($xml.Event.EventData.Data | Where-Object { $_.Name -in @('ResultCode','ErrorValue','ErrorCode') } | ForEach-Object { $_.'#text' }) -join ','
     Write-Host "Owned scheduler event id=$($event.Id) result=$codes"
   }
 } catch { Write-Host ('Owned scheduler events unavailable: '+$_.Exception.GetType().Name) }
}
function Read-Probe([string]$path) {
 $deadline=(Get-Date).AddSeconds(40)
 while(!(Test-Path -LiteralPath $path)) { if((Get-Date)-gt $deadline){Report-TaskDiagnostic $path; Report-OwnedTaskEvents; throw "Probe timeout"}; Start-Sleep -Milliseconds 250 }
 $r=@{}; Get-Content -LiteralPath $path | ForEach-Object { $p=$_ -split '=',2; $r[$p[0]]=$p[1] }
 Check ($r.Count -eq 8) 'native token report complete'
 Check ($r.owner -eq 'true' -and $r.admin -eq 'false' -and $r.builtin -eq 'false') 'actual dedicated nonadmin identity'
 Check ($r.session -eq '0') 'actual noninteractive session zero'
 Check ($r.imageWriteOpen -eq 'false') 'running image cannot be opened for writing'
 return $r
}
function Set-ExactAcl([string]$path,[bool]$writable) {
 $acl=New-Object System.Security.AccessControl.DirectorySecurity
 $acl.SetAccessRuleProtection($true,$false)
 foreach($id in @('S-1-5-18','S-1-5-32-544')) {
   $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule([System.Security.Principal.SecurityIdentifier]$id,'FullControl','ContainerInherit,ObjectInherit','None','Allow')))
 }
 $access=if($writable){'Modify'}else{'ReadAndExecute'}
 $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($account.SID,$access,'ContainerInherit,ObjectInherit','None','Allow')))
 Set-Acl -LiteralPath $path -AclObject $acl
}
try {
 $plain='Aa1!'+[Guid]::NewGuid().ToString('N')+[Guid]::NewGuid().ToString('N')
 $secure=ConvertTo-SecureString $plain -AsPlainText -Force
 $account=New-LocalUser -Name $user -Password $secure -PasswordNeverExpires -AccountNeverExpires -Description 'Disposable CI token comparison'
 $principal="$env:COMPUTERNAME\$user"
 $usersMember=[bool](Get-LocalGroupMember -SID 'S-1-5-32-545' | Where-Object SID -eq $account.SID)
 Write-Host "Synthetic account initial Users membership=$usersMember (unchanged)"
 Check (-not (Get-LocalGroupMember -SID 'S-1-5-32-544' | Where-Object SID -eq $account.SID)) 'synthetic account not in Administrators'
 New-Item -ItemType Directory -Path $root | Out-Null
 Set-ExactAcl $root $false
 New-Item -ItemType Directory -Path $reports | Out-Null
 Set-ExactAcl $reports $true
 Add-Type -Path (Join-Path $PSScriptRoot 'windows_boot_token_probe.cs') -OutputAssembly $exe -OutputType ConsoleApplication -ReferencedAssemblies 'System.ServiceProcess.dll','System.dll','System.Core.dll'
 $hash=(Get-FileHash -LiteralPath $exe).Hash
 $cred=New-Object System.Management.Automation.PSCredential($principal,$secure)
 # Same synthetic identity+binary+ACL, secondary-logon control only: not a boot/task token.
 $control=Join-Path $reports 'control.txt'
 try {
   $p=Start-Process -FilePath $exe -Credential $cred -LoadUserProfile -WorkingDirectory $root -ArgumentList @('task',$account.SID.Value,$control) -PassThru
   if(!$p.WaitForExit(15000)){$p.Kill(); Write-Host 'Control launch timed out'} else { Write-Host ('Owned foreground control exit=0x{0:X8}' -f ([int64]$p.ExitCode -band 0xffffffffL)) }
   if(Test-Path -LiteralPath $control){$controlFacts=Get-Content -LiteralPath $control -Raw | ConvertFrom-StringData; Write-Host "Control report: owner=$($controlFacts.owner), admin=$($controlFacts.admin), guard=$($controlFacts.guard), session=$($controlFacts.session)"}
   Report-TaskDiagnostic $control
 } catch { Write-Host ('Secondary-logon control failed: '+$_.Exception.GetType().FullName+' HRESULT=0x'+$_.Exception.HResult.ToString('X8')) }
 $scheduler=New-Object -ComObject 'Schedule.Service'; $scheduler.Connect()
 $folder=$scheduler.GetFolder('\'); $definition=$scheduler.NewTask(0)
 $definition.Principal.UserId=$principal; $definition.Principal.LogonType=1; $definition.Principal.RunLevel=0
 $definition.Settings.Enabled=$true; $definition.Settings.AllowDemandStart=$true; $definition.Settings.ExecutionTimeLimit='PT2M'
 $definition.Settings.DisallowStartIfOnBatteries=$false; $definition.Settings.StopIfGoingOnBatteries=$false
 $trigger=$definition.Triggers.Create(8); $trigger.Enabled=$true
 $action=$definition.Actions.Create(0); $action.Path=$exe
 $taskReport=Join-Path $reports 'task.txt'; $action.Arguments="task $($account.SID.Value) $taskReport"
 $task=$folder.RegisterTaskDefinition($name,$definition,6,$principal,$plain,1,$null)
 $registered=$task.Definition
 Write-Host "Owned task settings: enabled=$($registered.Settings.Enabled), demand=$($registered.Settings.AllowDemandStart), idle=$($registered.Settings.RunOnlyIfIdle), network=$($registered.Settings.RunOnlyIfNetworkAvailable), batteries=$($registered.Settings.DisallowStartIfOnBatteries)"
 Check ($registered.Triggers.Count -eq 1 -and $registered.Triggers.Item(1).Type -eq 8) 'registered BootTrigger'
 Check ($registered.Principal.LogonType -eq 1 -and $registered.Principal.RunLevel -eq 0) 'registered Password LeastPrivilege'
 $registeredUser=$registered.Principal.UserId
 if($registeredUser.StartsWith('.\')){$registeredUser=$env:COMPUTERNAME+$registeredUser.Substring(1)}
 $registeredSid=if($registeredUser.StartsWith('S-1-')){([System.Security.Principal.SecurityIdentifier]::new($registeredUser)).Value}else{([System.Security.Principal.NTAccount]::new($registeredUser)).Translate([System.Security.Principal.SecurityIdentifier]).Value}
 Check ($registeredSid -eq $account.SID.Value -and $registered.Actions.Count -eq 1 -and $registered.Actions.Item(1).Path -ceq $exe -and $registered.Actions.Item(1).Arguments -ceq $action.Arguments) 'registered exact synthetic SID and action'
 Add-Type -Path (Join-Path $PSScriptRoot 'windows_boot_logon_rights.cs') -ErrorAction Stop
 $sid=$account.SID.Value
 $before=@([SyntheticLogonRights]::Rights($user,$sid))
 Write-Host "Owned direct rights: batch=$($before -contains 'SeBatchLogonRight'), batch deny=$($before -contains 'SeDenyBatchLogonRight'), count=$($before.Count)"
 $interactive=[SyntheticLogonRights]::Logon($user,$sid,$secure,2)
 $batch=[SyntheticLogonRights]::Logon($user,$sid,$secure,4)
 Write-Host "Owned native logon statuses: interactive=$interactive batch=$batch"
 Check ($interactive -eq 0) 'synthetic credential accepted for interactive token only'
 if($batch -eq 1385 -and $before -notcontains 'SeBatchLogonRight' -and $before -notcontains 'SeDenyBatchLogonRight'){
   $addedBatchRight=$true
   [SyntheticLogonRights]::ChangeBatchRight($user,$sid,$true)
   $after=@([SyntheticLogonRights]::Rights($user,$sid))
   Check (($after -contains 'SeBatchLogonRight') -and (($after | Where-Object {$_ -ne 'SeBatchLogonRight'} | Sort-Object) -join ',' -ceq (($before | Sort-Object) -join ','))) 'only synthetic batch logon right added'
   $batch=[SyntheticLogonRights]::Logon($user,$sid,$secure,4)
   Write-Host "Owned batch logon after single right: $batch"
 }
 Check ($batch -eq 0) 'batch logon permitted without changing deny policy'
 # Native supported CLI avoids COM null-variant invocation ambiguity.
 $taskPath="\$name"
 $savedPreference=$ErrorActionPreference
 try {
   $ErrorActionPreference="Continue"
   $launchOutput=& "$env:SystemRoot\System32\schtasks.exe" /Run /TN $taskPath 2>&1
   $launchCode=$LASTEXITCODE
 } finally {$ErrorActionPreference=$savedPreference}
 Write-Host "Owned schtasks /Run exit=$launchCode"
 # CLI text contains only the synthetic fixture task path and Windows result.
 $launchOutput | ForEach-Object { Write-Host $_ }
 Report-TaskDiagnostic $taskReport
 if($launchCode -ne 0){Report-OwnedTaskEvents; throw 'Owned schtasks launch failed'}
 Report-OwnedTaskEvents
 $r=Read-Probe $taskReport
 Report-TaskDiagnostic $taskReport
 Write-Host "Task native facts: elevated=$($r.elevated), IL=$($r.integrity), guard=$($r.guard). Manual demand-start, NOT reboot proof."
 Check ($r.guard -eq 'true') 'task token satisfies unchanged agent guard'
 $deadline=(Get-Date).AddSeconds(15)
 do {
   $completed=$folder.GetTask($name)
   if((Get-Date)-gt $deadline){throw 'Owned task completion timeout'}
   if($completed.State -eq 4){Start-Sleep -Milliseconds 250}
 } while($completed.State -eq 4)
 Check ($completed.State -eq 3 -and $completed.LastTaskResult -eq 0) 'actual task completed successfully'
 Check ((Get-FileHash -LiteralPath $exe).Hash -eq $hash) 'executable bytes unchanged'
} finally {
 $plain=$null; $secure=$null; $cred=$null
 if($null -ne $task) {
   if($task.State -eq 4){$task.Stop(0)}
   $deadline=(Get-Date).AddSeconds(15)
   while($task.State -eq 4){if((Get-Date)-gt $deadline){throw 'Task fixture still running'}; Start-Sleep -Milliseconds 250}
   $folder.DeleteTask($name,0)
   Check ($null -eq (Get-ScheduledTask -TaskName $name -TaskPath '\' -ErrorAction SilentlyContinue)) 'owned task removed'
 }
 if($null -ne $account){
   $sid=$account.SID.Value
   if($addedBatchRight){
      $current=@([SyntheticLogonRights]::Rights($user,$sid))
      if($current -contains 'SeBatchLogonRight'){[SyntheticLogonRights]::ChangeBatchRight($user,$sid,$false)}
      $remaining=@([SyntheticLogonRights]::Rights($user,$sid))
      Check ($remaining -notcontains 'SeBatchLogonRight') 'only granted synthetic batch right removed'
      $addedBatchRight=$false
   }
   Remove-LocalUser -SID $account.SID
   Get-CimInstance Win32_UserProfile -Filter "SID='$sid'" | Remove-CimInstance
 }
 if(Test-Path -LiteralPath $root){Remove-Item -LiteralPath $root -Recurse -Force}
}
