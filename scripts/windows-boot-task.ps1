# Run locally as administrator only after pairing as the dedicated standard account.
[CmdletBinding()]
param(
 [Parameter(Mandatory=$true)][string]$Definition,
 [Parameter(Mandatory=$true)][string]$Sha256,
 [ValidateSet('Install','Remove')][string]$Action='Install'
)
$ErrorActionPreference='Stop'
$admin=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if(!$admin.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Run locally as administrator'}
if($Sha256 -notmatch '^[0-9a-fA-F]{64}$'){throw 'Independently verified release SHA256 required'}
$file=Get-Item -LiteralPath $Definition
if($file.Length -gt 65536 -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Invalid task definition file'}
$raw=Get-Content -LiteralPath $Definition -Raw
if($raw.Length -gt 65536 -or $raw -match '<!DOCTYPE|<!ENTITY'){throw 'Unsafe task definition'}
$xml=[xml]$raw
$ns=[Xml.XmlNamespaceManager]::new($xml.NameTable);$ns.AddNamespace('t','http://schemas.microsoft.com/windows/2004/02/mit/task')
function Node([string]$path){$n=$xml.SelectNodes($path,$ns);if($n.Count -ne 1){throw "Unexpected definition field: $path"};return $n.Item(0).InnerText}
$sid=Node '/t:Task/t:Principals/t:Principal/t:UserId'
$account=Get-LocalUser -SID ([Security.Principal.SecurityIdentifier]::new($sid))
if(!$account.Enabled -or $sid -in @('S-1-5-18','S-1-5-19','S-1-5-20')){throw 'Dedicated enabled local standard account required'}
if(Get-LocalGroupMember -SID 'S-1-5-32-544' | Where-Object {$_.SID.Value -eq $sid}){throw 'Administrator account prohibited'}
$prefix=Node '/t:Task/t:Actions/t:Exec/t:WorkingDirectory'
if(![IO.Path]::IsPathRooted($prefix) -or $prefix -notmatch '^[A-Za-z]:\\' -or $prefix -match '[%"\x00-\x1f]' -or $prefix.EndsWith('\')){throw 'Fixed local absolute prefix required'}
$resolved=(Resolve-Path -LiteralPath $prefix).Path
if($resolved -cne $prefix){throw 'Use exact canonical paired prefix'}
$exe=Join-Path $prefix 'agent.exe'
if((Get-Item -LiteralPath $prefix).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Reparse prefix prohibited'}
if((Get-Item -LiteralPath $exe).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Reparse executable prohibited'}
$expectedArgs='remote --resume-only --prefix "'+$prefix+'"'
if((Node '/t:Task/t:Actions/t:Exec/t:Command') -cne $exe -or (Node '/t:Task/t:Actions/t:Exec/t:Arguments') -cne $expectedArgs -or (Node '/t:Task/t:Principals/t:Principal/t:LogonType') -cne 'Password' -or (Node '/t:Task/t:Principals/t:Principal/t:RunLevel') -cne 'LeastPrivilege' -or (Node '/t:Task/t:Triggers/t:BootTrigger/t:Enabled') -cne 'true'){throw 'Not an exact paired boot definition'}
if((Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash -ine $Sha256){throw 'Installed executable checksum mismatch'}
# Never execute supplied XML or the supplied binary as administrator.
$principal="$env:COMPUTERNAME\$($account.Name)"
$sha=[Security.Cryptography.SHA256]::Create();try{$id=[BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($sid+'|'+$prefix))).Replace('-','').Substring(0,24)}finally{$sha.Dispose()}
$name="AI-Commander-Boot-$id"
$svc=New-Object -ComObject Schedule.Service;$svc.Connect();$folder=$svc.GetFolder('\')
$existing=$null
try{$existing=$folder.GetTask($name)}catch{if($_.Exception.HResult -ne -2147024894){throw}}
function Confirm-Exact($task){
 $acl=[Security.AccessControl.RawSecurityDescriptor]::new($task.GetSecurityDescriptor(4))
 $expectedMasks=@{'S-1-5-18'=0x10000000;'S-1-5-32-544'=0x10000000;$sid=0xA0000000}
 if($acl.DiscretionaryAcl.Count -ne 3 -or -not ($acl.ControlFlags -band [Security.AccessControl.ControlFlags]::DiscretionaryAclProtected)){throw 'Unexpected task DACL'}
 foreach($ace in $acl.DiscretionaryAcl){
   $who=$ace.SecurityIdentifier.Value
   if(!$expectedMasks.ContainsKey($who) -or $ace.AceType -ne [Security.AccessControl.AceType]::AccessAllowed -or ([int64]$ace.AccessMask -band 0xffffffffL) -ne ([int64]$expectedMasks[$who] -band 0xffffffffL)){throw 'Unexpected task ACE'}
   $expectedMasks.Remove($who)
 }
 if($expectedMasks.Count){throw 'Missing expected task ACE'}
 $d=$task.Definition
 $actual=$d.Principal.UserId
 if($actual.StartsWith('.\')){$actual=$env:COMPUTERNAME+$actual.Substring(1)}
 $actualSid=if($actual.StartsWith('S-1-')){([Security.Principal.SecurityIdentifier]::new($actual)).Value}else{([Security.Principal.NTAccount]::new($actual)).Translate([Security.Principal.SecurityIdentifier]).Value}
 if($actualSid -ne $sid -or $d.Principal.LogonType -ne 1 -or $d.Principal.RunLevel -ne 0 -or $d.Triggers.Count -ne 1 -or $d.Triggers.Item(1).Type -ne 8 -or $d.Actions.Count -ne 1 -or $d.Actions.Item(1).Path -cne $exe -or $d.Actions.Item(1).Arguments -cne $expectedArgs -or $d.Actions.Item(1).WorkingDirectory -cne $prefix){throw 'Refusing to modify a mismatched task'}
}
Write-Host "Local account: $principal; executable: $exe; action: $Action; task: $name"
if((Read-Host 'Type YES to authorize this exact local action') -cne 'YES'){throw 'Cancelled'}
if($Action -eq 'Remove'){
 if(!$existing){Write-Host 'Already absent';return}
 Confirm-Exact $existing
 if($existing.State -eq 4){throw 'Stop the exact task first; no forced termination'}
 $folder.DeleteTask($name,0)
 Write-Host 'Task removed. State and remote authorization retained. Review account batch logon right separately.'
 return
}
if($existing){throw 'Task already exists. No overwrite.'}
$d=$svc.NewTask(0)
$d.RegistrationInfo.Description='AI Commander dedicated standard account; resume only'
$d.Principal.UserId=$sid;$d.Principal.LogonType=1;$d.Principal.RunLevel=0
$d.Settings.Enabled=$true;$d.Settings.AllowDemandStart=$true;$d.Settings.ExecutionTimeLimit='PT0S'
$d.Settings.MultipleInstances=2;$d.Settings.DisallowStartIfOnBatteries=$false;$d.Settings.StopIfGoingOnBatteries=$false
$d.Settings.StartWhenAvailable=$false
$trigger=$d.Triggers.Create(8);$trigger.Enabled=$true
$exec=$d.Actions.Create(0);$exec.Path=$exe;$exec.Arguments=$expectedArgs;$exec.WorkingDirectory=$prefix
$sddl="D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGX;;;$sid)"
$secure=Read-Host "Password for $principal (local Task Scheduler only)" -AsSecureString
$ptr=[Runtime.InteropServices.Marshal]::SecureStringToGlobalAllocUnicode($secure)
$plain=$null;$registered=$null
try{
 $plain=[Runtime.InteropServices.Marshal]::PtrToStringUni($ptr)
 $registered=$folder.RegisterTaskDefinition($name,$d,18,$principal,$plain,1,$sddl)
 Confirm-Exact $registered
 Write-Host 'Boot task registered but not started. Dedicated account must have Log on as a batch job; coordinate local policy with administrator. Actual boot not verified.'
}catch{
 if($registered){$folder.DeleteTask($name,0)}
 throw
}finally{
 $plain=$null;[Runtime.InteropServices.Marshal]::ZeroFreeGlobalAllocUnicode($ptr);$secure.Dispose()
}
