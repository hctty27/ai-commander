# Diagnostic only: disposable CI, exact synthetic account+service, no network/product.
$ErrorActionPreference='Stop'
if($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_OS -ne 'Windows'){throw 'Use disposable Windows CI only'}
$tag=[Guid]::NewGuid().ToString('N').Substring(0,12)
$root="C:\aic-scmprobe-$tag"; $user="aics$tag"; $name="aic-scm-$tag"
$reports=Join-Path $root 'reports'; $exe=Join-Path $root 'probe.exe'; $report=Join-Path $reports 'service.txt'
$account=$null; $cred=$null; $passed=$false; $addedServiceRight=$false; $plain=$null; $secure=$null
function Check($condition,[string]$label){if(!$condition){throw "FAIL: $label"}; Write-Host "PASS: $label"}
function Show-OwnedScmEvents {
 try {
   $xpath="*[System[Provider[@Name='Service Control Manager'] and (EventID=7038 or EventID=7041 or EventID=7000)] and EventData[Data[@Name='param1']='$name']]"
   $events=Get-WinEvent -LogName System -FilterXPath $xpath -MaxEvents 10 -ErrorAction Stop
   foreach($event in $events){Write-Host "Owned SCM event id=$($event.Id)"}
 } catch {Write-Host ('Owned SCM event unavailable: '+$_.Exception.GetType().Name)}
}
function Show-OwnedService {
 $svc=Get-CimInstance Win32_Service -Filter "Name='$name'"
 if($null -ne $svc){Write-Host "Owned service state=$($svc.State), ExitCode=$($svc.ExitCode), ServiceSpecificExitCode=$($svc.ServiceSpecificExitCode), start mode=$($svc.StartMode)"}
 foreach($suffix in @('.entered','.error','.tmp','.stopped')){
   $p=$report+$suffix; if(Test-Path -LiteralPath $p){Write-Host "Owned report $suffix present"; if($suffix -eq '.error'){Write-Host (Get-Content -LiteralPath $p -Raw)}}
 }
}
function Resolve-SyntheticSid([string]$startName) {
 if([string]::IsNullOrWhiteSpace($startName)){return $null}
 # SCM can render a local account as .\name or COMPUTER\name.
 if($startName.StartsWith('.\')){$startName=$env:COMPUTERNAME+$startName.Substring(1)}
 try { return ([System.Security.Principal.NTAccount]::new($startName)).Translate([System.Security.Principal.SecurityIdentifier]).Value }
 catch { Write-Host ('Owned account resolution failed type='+$_.Exception.GetType().FullName); return $null }
}
function Set-ExactAcl([string]$path,[bool]$writable){
 $acl=New-Object System.Security.AccessControl.DirectorySecurity
 $acl.SetAccessRuleProtection($true,$false)
 foreach($id in @('S-1-5-18','S-1-5-32-544')){
  $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule([System.Security.Principal.SecurityIdentifier]$id,'FullControl','ContainerInherit,ObjectInherit','None','Allow')))
 }
 $access=if($writable){'Modify'}else{'ReadAndExecute'}
 $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($account.SID,$access,'ContainerInherit,ObjectInherit','None','Allow')))
 Set-Acl -LiteralPath $path -AclObject $acl
}
try {
 $plain='Aa1!'+[Guid]::NewGuid().ToString('N')+[Guid]::NewGuid().ToString('N')
 $secure=ConvertTo-SecureString $plain -AsPlainText -Force
 $plain=$null
 $account=New-LocalUser -Name $user -Password $secure -PasswordNeverExpires -AccountNeverExpires -Description 'Disposable CI SCM diagnostic'
 $principal="$env:COMPUTERNAME\$user"
 $usersMember=[bool](Get-LocalGroupMember -SID 'S-1-5-32-545' | Where-Object SID -eq $account.SID)
 Write-Host "Synthetic account Users membership=$usersMember (unchanged)"
 Check (-not (Get-LocalGroupMember -SID 'S-1-5-32-544' | Where-Object SID -eq $account.SID)) 'synthetic account not Administrator'
 New-Item -ItemType Directory -Path $root | Out-Null; Set-ExactAcl $root $false
 New-Item -ItemType Directory -Path $reports | Out-Null; Set-ExactAcl $reports $true
 Add-Type -Path (Join-Path $PSScriptRoot 'windows_scm_token_probe.cs') -OutputAssembly $exe -OutputType ConsoleApplication -ReferencedAssemblies 'System.ServiceProcess.dll','System.dll','System.Core.dll'
 $hash=(Get-FileHash -LiteralPath $exe).Hash
 $cred=New-Object System.Management.Automation.PSCredential($principal,$secure)
 $image='"'+$exe+'" service '+$name+' '+$account.SID.Value+' '+$report
 try {
   # Standard SCM registration only. No manually granting SeServiceLogonRight or modifying LSA policy.
   Write-Host 'Owned SCM stage: before New-Service'
   $controller=New-Service -Name $name -BinaryPathName $image -Credential $cred -StartupType Manual -ErrorAction Stop
   $controllerType=if($null -eq $controller){'<null>'}else{$controller.GetType().FullName}
   Write-Host "Owned SCM stage: New-Service returned type=$controllerType"
   if($controller -is [System.ServiceProcess.ServiceController]){$controller.Dispose()}
   $registered=Get-CimInstance Win32_Service -Filter "Name='$name'" -ErrorAction Stop
   Check ($null -ne $registered -and $registered.Name -eq $name) 'SCM exact owned registered object'
   $key="HKLM:\SYSTEM\CurrentControlSet\Services\$name"
   $reg=Get-ItemProperty -LiteralPath $key -ErrorAction Stop
   $cimSid=Resolve-SyntheticSid $registered.StartName
   $registrySid=Resolve-SyntheticSid $reg.ObjectName
   $cimExact=$registered.PathName -ceq $image
   $registryExact=$reg.ImagePath -ceq $image
   $cimIdentity=$cimSid -eq $account.SID.Value
   $registryIdentity=$registrySid -eq $account.SID.Value
   Write-Host "Owned fixture checks: CIM exact image=$cimExact; registry exact image=$registryExact; CIM same SID=$cimIdentity; registry same SID=$registryIdentity; mode=$($registered.StartMode); registry start=$($reg.Start)"
   Write-Host "Owned expected image length=$($image.Length); CIM image length=$($registered.PathName.Length); registry image length=$($reg.ImagePath.Length)"
   Check ($cimExact -and $registryExact -and $cimIdentity -and $registryIdentity -and $registered.StartMode -eq 'Manual' -and $reg.Start -eq 3) 'SCM exact synthetic SID and instance image in CIM and registry'
   Add-Type -Path (Join-Path $PSScriptRoot 'windows_scm_logon_rights.cs') -ErrorAction Stop
   $sid=$account.SID.Value
   $before=@([SyntheticLogonRights]::Rights($user,$sid))
   Write-Host "Owned direct rights: service=$($before -contains 'SeServiceLogonRight'), service deny=$($before -contains 'SeDenyServiceLogonRight'), batch=$($before -contains 'SeBatchLogonRight'), batch deny=$($before -contains 'SeDenyBatchLogonRight'), count=$($before.Count)"
   $interactive=[SyntheticLogonRights]::Logon($user,$sid,$secure,2)
   $batch=[SyntheticLogonRights]::Logon($user,$sid,$secure,4)
   $serviceLogin=[SyntheticLogonRights]::Logon($user,$sid,$secure,5)
   Write-Host "Owned native logon status: interactive=$interactive batch=$batch service=$serviceLogin"
   Check ($interactive -eq 0) 'synthetic credential accepted for local interactive logon (token only)'
   if($serviceLogin -eq 1385 -and $before -notcontains 'SeServiceLogonRight' -and $before -notcontains 'SeDenyServiceLogonRight'){
      # Exact documented missing service logon type; only temporary standard service logon right, never administrator group/privilege.
      $addedServiceRight=$true
      [SyntheticLogonRights]::ChangeServiceRight($user,$sid,$true)
      $after=@([SyntheticLogonRights]::Rights($user,$sid))
      Check (($after -contains 'SeServiceLogonRight') -and (($after | Where-Object {$_ -ne 'SeServiceLogonRight'} | Sort-Object) -join ',' -ceq (($before | Sort-Object) -join ','))) 'only synthetic service logon right added'
      $serviceLogin=[SyntheticLogonRights]::Logon($user,$sid,$secure,5)
      Write-Host "Owned service logon after single right: $serviceLogin"
   }
   Check ($serviceLogin -eq 0) 'synthetic service logon permitted without changing deny policy'
   Write-Host 'Owned SCM stage: before Start-Service'
   Start-Service -Name $name -ErrorAction Stop
   Write-Host 'Owned SCM stage: Start-Service returned'
 } catch {
   $errorNode=$_.Exception
   while($null -ne $errorNode) {
     $native=''; if($errorNode -is [System.ComponentModel.Win32Exception]){$native=" native=$($errorNode.NativeErrorCode)"}
     Write-Host ("Owned SCM error type="+$errorNode.GetType().FullName+" HRESULT=0x"+$errorNode.HResult.ToString('X8')+$native)
     $errorNode=$errorNode.InnerException
   }
   Show-OwnedService
   Show-OwnedScmEvents
   # Fixture-only messages distinguish check failure from API failure; credentials never supplied as script command arguments.
   Write-Host ('Owned SCM error label: '+$_.FullyQualifiedErrorId)
   throw 'Owned SCM registration or start failed; no explicit rights modified'
 }
 $deadline=(Get-Date).AddSeconds(30)
 while(!(Test-Path -LiteralPath $report)){if((Get-Date)-gt $deadline){Show-OwnedService; throw 'Owned SCM report timeout'}; Start-Sleep -Milliseconds 250}
 $facts=Get-Content -LiteralPath $report -Raw | ConvertFrom-StringData
 Check ($facts.Count -eq 8) 'native report complete'
 Write-Host "SCM native token: owner=$($facts.owner) admin=$($facts.admin) builtin=$($facts.builtin) elevated=$($facts.elevated) IL=$($facts.integrity) session=$($facts.session) guard=$($facts.guard)"
 Check ($facts.owner -eq 'true' -and $facts.admin -eq 'false' -and $facts.builtin -eq 'false') 'SCM dedicated nonadmin identity'
 Check ($facts.session -eq '0') 'SCM noninteractive Session0'
 Check ($facts.imageWriteOpen -eq 'false') 'SCM running image cannot be opened for writing'
 $running=Get-Service -Name $name; Check ($running.Status -eq 'Running') 'SCM running'; $running.Dispose()
 Stop-Service -Name $name -ErrorAction Stop
 $stopped=Get-Service -Name $name; Check ($stopped.Status -eq 'Stopped') 'SCM stopped'; $stopped.Dispose()
 Check ((Get-Content -LiteralPath ($report+'.stopped') -Raw) -eq 'stopped') 'native OnStop received'
 Check ((Get-FileHash -LiteralPath $exe).Hash -eq $hash) 'executable bytes unchanged'
 Check ($facts.guard -eq 'true') 'SCM raw token satisfies unchanged agent guard'
 $passed=$true
} finally {
 $plain=$null; $secure=$null; $cred=$null
 $svc=Get-Service -Name $name -ErrorAction SilentlyContinue
 if($null -ne $svc){
   if($svc.Status -ne 'Stopped'){Stop-Service -Name $name -ErrorAction Stop}
   $svc.Dispose(); $svc=$null
   & sc.exe delete $name | Out-Null
   if($LASTEXITCODE -ne 0){throw 'SCM fixture removal failed'}
   $deadline=(Get-Date).AddSeconds(15)
   while($null -ne ($pending=Get-Service -Name $name -ErrorAction SilentlyContinue)){$pending.Dispose(); if((Get-Date)-gt $deadline){throw 'SCM fixture still present'}; Start-Sleep -Milliseconds 250}
 }
 if($null -ne $account){
   $sid=$account.SID.Value
   if($addedServiceRight){
      $current=@([SyntheticLogonRights]::Rights($user,$sid))
      if($current -contains 'SeServiceLogonRight'){[SyntheticLogonRights]::ChangeServiceRight($user,$sid,$false)}
      $remaining=@([SyntheticLogonRights]::Rights($user,$sid))
      Check ($remaining -notcontains 'SeServiceLogonRight') 'only granted synthetic right removed'
      $addedServiceRight=$false
   }
   Remove-LocalUser -SID $account.SID
   Get-CimInstance Win32_UserProfile -Filter "SID='$sid'" | Remove-CimInstance
 }
 if(Test-Path -LiteralPath $root){Remove-Item -LiteralPath $root -Recurse -Force}
 Write-Host "Owned SCM fixture cleaned; manual service start only, actual boot NOT tested. guard passed=$passed"
}
