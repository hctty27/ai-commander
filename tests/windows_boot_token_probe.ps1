# Synthetic native token test only. No product binary, network, remote requests, or real account changes.
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_OS -ne 'Windows') { throw 'Use disposable Windows CI only' }
$tag=[Guid]::NewGuid().ToString('N').Substring(0,12)
$root="C:\aic-bootprobe-$tag"; $user="aicp$tag"; $name="aic-token-$tag"
$reports=Join-Path $root 'reports'; $exe=Join-Path $root 'probe.exe'
$account=$null; $task=$null; $folder=$null; $serviceCreated=$false
function Check($condition,[string]$label) { if(-not $condition) { throw "FAIL: $label" }; Write-Host "PASS: $label" }
function Read-Probe([string]$path) {
 $deadline=(Get-Date).AddSeconds(40)
 while(!(Test-Path -LiteralPath $path)) { if((Get-Date)-gt $deadline){throw "Probe timeout"}; Start-Sleep -Milliseconds 250 }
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
 Check (-not (Get-LocalGroupMember -SID 'S-1-5-32-544' | Where-Object SID -eq $account.SID)) 'synthetic account not in Administrators'
 New-Item -ItemType Directory -Path $root | Out-Null
 Set-ExactAcl $root $false
 New-Item -ItemType Directory -Path $reports | Out-Null
 Set-ExactAcl $reports $true
 Add-Type -Path (Join-Path $PSScriptRoot 'windows_boot_token_probe.cs') -OutputAssembly $exe -OutputType ConsoleApplication -ReferencedAssemblies 'System.ServiceProcess.dll','System.dll','System.Core.dll'
 $hash=(Get-FileHash -LiteralPath $exe).Hash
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
 Check ($registered.Triggers.Count -eq 1 -and $registered.Triggers.Item(1).Type -eq 8) 'registered BootTrigger'
 Check ($registered.Principal.LogonType -eq 1 -and $registered.Principal.RunLevel -eq 0) 'registered Password LeastPrivilege'
 $running=$task.Run($null)
 $r=Read-Probe $taskReport
 Write-Host "Task native facts: elevated=$($r.elevated), IL=$($r.integrity), guard=$($r.guard). Manual demand-start, NOT reboot proof."
 Check ($r.guard -eq 'true') 'task token satisfies unchanged agent guard'
 $cred=New-Object System.Management.Automation.PSCredential($principal,$secure)
 $serviceReport=Join-Path $reports 'service.txt'; $image='"'+$exe+'" service '+$name+' '+$account.SID.Value+' '+$serviceReport
 $serviceStarted=$false
 try {
   New-Service -Name $name -BinaryPathName $image -Credential $cred -StartupType Manual | Out-Null
   $serviceCreated=$true
   Start-Service -Name $name
   $serviceStarted=$true
 } catch { Write-Host 'SCM comparison unavailable without rights changes; no rights explicitly added.' }
 if($serviceStarted) {
   $s=Read-Probe $serviceReport
   Write-Host "SCM native facts: elevated=$($s.elevated), IL=$($s.integrity), guard=$($s.guard). Diagnostic only."
   Stop-Service -Name $name -ErrorAction Stop
 }
 Check ((Get-FileHash -LiteralPath $exe).Hash -eq $hash) 'executable bytes unchanged'
} finally {
 $plain=$null; $secure=$null; $cred=$null
 if($null -ne $task) {
   if($task.State -eq 4){$task.Stop(0)}
   $deadline=(Get-Date).AddSeconds(15)
   while($task.State -eq 4){if((Get-Date)-gt $deadline){throw 'Task fixture still running'}; Start-Sleep -Milliseconds 250}
   $folder.DeleteTask($name,0)
 }
 $svc=Get-Service -Name $name -ErrorAction SilentlyContinue
 if($null -ne $svc) {
   if($svc.Status -ne 'Stopped'){Stop-Service -Name $name -ErrorAction Stop}
   $svc.Dispose(); $svc=$null
   & sc.exe delete $name | Out-Null
   if($LASTEXITCODE -ne 0){throw 'SCM fixture removal failed'}
   $deadline=(Get-Date).AddSeconds(15)
   while($null -ne ($pending=Get-Service -Name $name -ErrorAction SilentlyContinue)){$pending.Dispose(); if((Get-Date)-gt $deadline){throw 'SCM fixture still present'}; Start-Sleep -Milliseconds 250}
 }
 if($null -ne $account){
   $sid=$account.SID.Value
   Remove-LocalUser -SID $account.SID
   Get-CimInstance Win32_UserProfile -Filter "SID='$sid'" | Remove-CimInstance
 }
 if(Test-Path -LiteralPath $root){Remove-Item -LiteralPath $root -Recurse -Force}
}
