# Future-only OS-user boot helper. Execute only from independently pinned protected elevated stage after actual native ready-and-stopped proof.
[CmdletBinding()]
param(
 [Parameter(Mandatory=$true)][string]$Definition,
 [Parameter(Mandatory=$true)][string]$Sha256,
 [Parameter(Mandatory=$true)][string]$ApprovedOwnerSid,
 [Parameter(Mandatory=$true)][string]$ApprovedDefinitionHash,
 [Parameter(Mandatory=$true)][string]$ApprovedLaunchHash,
 [Parameter(Mandatory=$true)][string]$ApprovedPairHash
)
$ErrorActionPreference='Stop'
$admin=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if(!$admin.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Run locally as administrator'}
if($Sha256 -cnotmatch '^[0-9a-f]{64}$' -or $ApprovedDefinitionHash -cnotmatch '^[0-9a-f]{64}$' -or $ApprovedLaunchHash -cnotmatch '^[0-9a-f]{64}$' -or $ApprovedPairHash -cnotmatch '^[0-9a-f]{64}$'){throw 'Independent release and local-approved definition/receipt digests required'}
$file=Get-Item -LiteralPath $Definition
if($file.Length -gt 65536 -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Invalid task definition file'}
$sha=[Security.Cryptography.SHA256]::Create();try{$stream=[IO.File]::Open($file.FullName,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read);try{if($stream.Length -gt 65536){throw 'Definition size exceeded'};$actual=[BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-','').ToLowerInvariant();if($actual -cne $ApprovedDefinitionHash){throw 'Task definition changed from exact local-approved plan'};$stream.Position=0;$reader=[IO.StreamReader]::new($stream,[Text.UTF8Encoding]::new($false,$true),$false);try{$raw=$reader.ReadToEnd()}finally{$reader.Dispose()}}finally{$stream.Dispose()}}finally{$sha.Dispose()}
if($raw.Length -gt 65536 -or $raw -match '<!DOCTYPE|<!ENTITY'){throw 'Unsafe task definition'}
$xml=[xml]$raw
$ns=[Xml.XmlNamespaceManager]::new($xml.NameTable);$ns.AddNamespace('t','http://schemas.microsoft.com/windows/2004/02/mit/task')
function Node([string]$path){$n=$xml.SelectNodes($path,$ns);if($n.Count -ne 1){throw "Unexpected definition field: $path"};return $n.Item(0).InnerText}
$sid=Node '/t:Task/t:Principals/t:Principal/t:UserId'
if($sid -cne $ApprovedOwnerSid){throw 'Unexpected task account; local consent does not match'}
$account=Get-LocalUser -SID ([Security.Principal.SecurityIdentifier]::new($sid))
if(!$account.Enabled -or $sid -in @('S-1-5-18','S-1-5-19','S-1-5-20')){throw 'Dedicated enabled local standard account required'}
if(Get-LocalGroupMember -SID 'S-1-5-32-544' | Where-Object {$_.SID.Value -eq $sid}){throw 'Administrator account prohibited'}
$prefix=Node '/t:Task/t:Actions/t:Exec/t:WorkingDirectory'
# WindowsInstallPrefix emits canonical extended-length DOS paths; the native
# task retains that exact action. Only project a strict \\?\X:\ form to DOS
# for PowerShell's local filesystem inspection. Never permit UNC/device paths.
$extended=$prefix.StartsWith('\\?\',[StringComparison]::Ordinal)
$localPrefix=if($extended){$prefix.Substring(4)}else{$prefix}
$driveShape=$localPrefix -match '^[A-Za-z]:\\[^\\]'
$unsafeChars=$localPrefix -match '[%"\x00-\x1f]'
$trailingSlash=$localPrefix.EndsWith('\')
if(!$driveShape -or $unsafeChars -or $trailingSlash){throw "Fixed local absolute prefix required (extended=$extended driveShape=$driveShape unsafeChars=$unsafeChars trailingSlash=$trailingSlash)"}
$parts=$localPrefix.Substring(3).Split('\')
foreach($part in $parts){
 if([string]::IsNullOrEmpty($part) -or $part -in @('.','..') -or $part -match '[:*?<>|/]' -or $part.EndsWith('.') -or $part.EndsWith(' ')){throw 'Unsafe local prefix component'}
}
$drive=[IO.DriveInfo]::new($localPrefix.Substring(0,3))
if($drive.DriveType -ne [IO.DriveType]::Fixed -or $drive.DriveFormat -ne 'NTFS'){throw 'Fixed local NTFS prefix required'}
$resolved=(Resolve-Path -LiteralPath $localPrefix).Path
if($resolved -cne $localPrefix){throw 'Use exact canonical paired prefix'}
$exe=$prefix+'\agent.exe'
$localExe=Join-Path $localPrefix 'agent.exe'
$expectedArgs='remote --resume-os-user --prefix "'+$prefix+'"'
if((Node '/t:Task/t:Actions/t:Exec/t:Command') -cne $exe -or (Node '/t:Task/t:Actions/t:Exec/t:Arguments') -cne $expectedArgs -or (Node '/t:Task/t:Principals/t:Principal/t:LogonType') -cne 'Password' -or (Node '/t:Task/t:Principals/t:Principal/t:RunLevel') -cne 'LeastPrivilege' -or (Node '/t:Task/t:Triggers/t:BootTrigger/t:Enabled') -cne 'true'){throw 'Not an exact OS-user resumed boot definition'}
# Never execute supplied XML or the supplied binary as administrator.
$principal="$env:COMPUTERNAME\$($account.Name)"
$sha=[Security.Cryptography.SHA256]::Create();try{$id=[BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($sid+'|'+$prefix))).Replace('-','').Substring(0,24)}finally{$sha.Dispose()}
$name="AI-Commander-Boot-$id"
$svc=New-Object -ComObject Schedule.Service;$svc.Connect();$folder=$svc.GetFolder('\')
$existing=$null
try{$existing=$folder.GetTask($name)}catch{if($_.Exception.HResult -ne -2147024894){throw}}
# Scheduler normalizes GA to FILE_ALL_ACCESS and GRGX to
# FILE_GENERIC_READ | FILE_GENERIC_EXECUTE. Compare the exact native masks:
# the ordinary device account must never gain write/delete/ACL-change access.
function Confirm-TaskDacl($acl,[string]$sid){
 $expectedMasks=@{'S-1-5-18'=0x001F01FF;'S-1-5-32-544'=0x001F01FF}
 $expectedMasks[$sid]=0x001200A9
 if(!$acl.Owner -or $acl.Owner.Value -ne 'S-1-5-32-544' -or $acl.DiscretionaryAcl.Count -ne 3 -or -not ($acl.ControlFlags -band [Security.AccessControl.ControlFlags]::DiscretionaryAclProtected)){throw 'Unexpected task DACL owner or shape'}
 foreach($ace in $acl.DiscretionaryAcl){
   $who=$ace.SecurityIdentifier.Value
   if(!$expectedMasks.ContainsKey($who) -or $ace.AceType -ne [Security.AccessControl.AceType]::AccessAllowed -or $ace.AceFlags -ne [Security.AccessControl.AceFlags]::None -or ([int64]$ace.AccessMask -band 0xffffffffL) -ne $expectedMasks[$who]){throw 'Unexpected task ACE'}
   $expectedMasks.Remove($who)
 }
 if($expectedMasks.Count){throw 'Missing expected task ACE'}
}
function Confirm-Exact($task){
 $acl=[Security.AccessControl.RawSecurityDescriptor]::new($task.GetSecurityDescriptor(5))
 Confirm-TaskDacl $acl $sid
 $d=$task.Definition
 $actual=$d.Principal.UserId
 if($actual.StartsWith('.\')){$actual=$env:COMPUTERNAME+$actual.Substring(1)}
 $actualSid=if($actual.StartsWith('S-1-')){([Security.Principal.SecurityIdentifier]::new($actual)).Value}else{([Security.Principal.NTAccount]::new($actual)).Translate([Security.Principal.SecurityIdentifier]).Value}
 if($actualSid -ne $sid -or $d.Principal.LogonType -ne 1 -or $d.Principal.RunLevel -ne 0 -or $d.Triggers.Count -ne 1 -or $d.Triggers.Item(1).Type -ne 8 -or $d.Actions.Count -ne 1 -or $d.Actions.Item(1).Path -cne $exe -or $d.Actions.Item(1).Arguments -cne $expectedArgs -or $d.Actions.Item(1).WorkingDirectory -cne $prefix -or -not $d.Triggers.Item(1).Enabled -or $d.Settings.RestartCount -ne 0 -or $d.Settings.MultipleInstances -ne 2 -or -not $d.Settings.Enabled -or -not $d.Settings.AllowDemandStart){throw 'Refusing to modify a mismatched task'}
}
Write-Host "Locally approved ordinary account: $principal; executable: $exe; task: $name"
# Ordinary account already explicitly confirmed this exact automatic-start plan.
# UAC and necessary local account password are the only additional prompts.
if($existing){throw 'Task already exists. No overwrite or adoption.'}
# Compile only this embedded trusted helper. No supplied script/binary executes elevated.
if(-not ('AicOsUserBootOwnerVerification' -as [type])){
Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Text;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Security.Cryptography;
using Microsoft.Win32.SafeHandles;
public static class AicOsUserBootOwnerVerification {
 [DllImport("advapi32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)] static extern bool LogonUserW(string user,string domain,IntPtr password,int logon,int provider,out IntPtr token);
 [DllImport("advapi32.dll",SetLastError=true)] static extern bool GetTokenInformation(IntPtr token,int kind,IntPtr buffer,int size,out int count);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool CloseHandle(IntPtr h);
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)] static extern uint GetFinalPathNameByHandleW(SafeFileHandle h,StringBuilder path,uint length,uint flags);
 [StructLayout(LayoutKind.Sequential)] struct NativeFileInfo {
  public uint attributes,creationLow,creationHigh,accessLow,accessHigh,writeLow,writeHigh,volume,sizeHigh,sizeLow,links,indexHigh,indexLow;
 }
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetFileInformationByHandle(SafeFileHandle file,out NativeFileInfo info);
 static int TokenInt(IntPtr token,int kind){
  int n;GetTokenInformation(token,kind,IntPtr.Zero,0,out n);
  if(n<4||n>65536)throw new Win32Exception();
  IntPtr p=Marshal.AllocHGlobal(n);
  try{
   if(!GetTokenInformation(token,kind,p,n,out n))throw new Win32Exception();
   if(kind==20)return Marshal.ReadInt32(p);
   SecurityIdentifier sid=new SecurityIdentifier(Marshal.ReadIntPtr(p));
   string[] values=sid.Value.Split('-');return Int32.Parse(values[values.Length-1]);
  }finally{Marshal.FreeHGlobal(p);}
 }
 static FileStream VerifyOrdinaryFile(string path,string expectedFinal,string expectedHash,string sid,bool privateReceipt){
  FileStream file=null;
  try{
   FileAttributes flags=File.GetAttributes(path);
   if((flags&(FileAttributes.ReparsePoint|FileAttributes.Directory))!=0)throw new IOException("Invalid owner installation file");
   file=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read);
   NativeFileInfo info;
   if(!GetFileInformationByHandle(file.SafeFileHandle,out info))throw new Win32Exception();
   if(info.links!=1||(info.attributes&0x400)!=0)throw new IOException("Installation file must be a single-link ordinary file");
   var acl=file.GetAccessControl();
   SecurityIdentifier owner=(SecurityIdentifier)acl.GetOwner(typeof(SecurityIdentifier));
   if(owner.Value!=sid)throw new UnauthorizedAccessException("Installation file owner differs from ordinary device account");
   if(privateReceipt){
    var rules=acl.GetAccessRules(true,true,typeof(SecurityIdentifier));
    if(!acl.AreAccessRulesProtected||rules.Count!=1)throw new UnauthorizedAccessException("Private receipt DACL changed");
    var rule=(System.Security.AccessControl.FileSystemAccessRule)rules[0];
    if(((SecurityIdentifier)rule.IdentityReference).Value!=sid||rule.IsInherited||rule.AccessControlType!=System.Security.AccessControl.AccessControlType.Allow||(int)rule.FileSystemRights!=0x13019f)throw new UnauthorizedAccessException("Private receipt grant changed");
   }
   StringBuilder final=new StringBuilder(32768);
   uint length=GetFinalPathNameByHandleW(file.SafeFileHandle,final,(uint)final.Capacity,0);
   if(length==0||length>=final.Capacity)throw new Win32Exception();
   if(!String.Equals(final.ToString(),expectedFinal,StringComparison.Ordinal))throw new IOException("Opened installation file differs from exact canonical task path");
   using(SHA256 hash=SHA256.Create()){
    string actual=BitConverter.ToString(hash.ComputeHash(file)).Replace("-","");
    if(!String.Equals(actual,expectedHash,StringComparison.OrdinalIgnoreCase))throw new IOException("Installed image or approved private receipt checksum mismatch");
   }
   FileStream result=file;file=null;return result;
  }finally{if(file!=null)file.Dispose();}
 }
 public static FileStream[] Verify(string user,string domain,string sid,IntPtr password,string localPrefix,string expectedFinal,string expectedHash,string launchHash,string pairHash){
  IntPtr token; if(!LogonUserW(user,domain,password,4,0,out token))throw new Win32Exception(Marshal.GetLastWin32Error());
  FileStream image=null,launch=null,pair=null;
  string caller;using(WindowsIdentity entry=WindowsIdentity.GetCurrent())caller=entry.User.Value;
  try{
   using(WindowsIdentity identity=new WindowsIdentity(token)){
    if(identity.User.Value!=sid || new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator) || TokenInt(token,20)!=0 || TokenInt(token,25)>=0x3000)throw new UnauthorizedAccessException("Owner batch token is not the exact ordinary device account");
    using(WindowsImpersonationContext scope=identity.Impersonate()){
     using(WindowsIdentity effective=WindowsIdentity.GetCurrent())if(effective.User.Value!=sid)throw new UnauthorizedAccessException("Owner token was not applied");
     string current=Path.GetPathRoot(localPrefix);
     foreach(string part in localPrefix.Substring(current.Length).Split('\\')){
      current=Path.Combine(current,part);
      FileAttributes attributes=File.GetAttributes(current);
      if((attributes&FileAttributes.ReparsePoint)!=0 || (attributes&FileAttributes.Directory)==0)throw new IOException("Invalid owner prefix component");
     }
     image=VerifyOrdinaryFile(Path.Combine(localPrefix,"agent.exe"),expectedFinal,expectedHash,sid,false);
     string expectedPrefix=expectedFinal.Substring(0,expectedFinal.Length-"agent.exe".Length);
     launch=VerifyOrdinaryFile(Path.Combine(localPrefix,"launch.json"),expectedPrefix+"launch.json",launchHash,sid,true);
     pair=VerifyOrdinaryFile(Path.Combine(localPrefix,"os-user-pair.json"),expectedPrefix+"os-user-pair.json",pairHash,sid,true);
    }
   }
   using(WindowsIdentity restored=WindowsIdentity.GetCurrent())if(restored.User.Value!=caller)throw new UnauthorizedAccessException("Caller token was not restored");
   FileStream[] result=new FileStream[]{image,launch,pair};image=null;launch=null;pair=null;return result;
  }finally{if(image!=null)image.Dispose();if(launch!=null)launch.Dispose();if(pair!=null)pair.Dispose();CloseHandle(token);}
 }
}
'@ -ErrorAction Stop
}

$d=$svc.NewTask(0)
$d.RegistrationInfo.Description='AI Commander OS-user ordinary account; native resume only'
$d.Principal.UserId=$sid;$d.Principal.LogonType=1;$d.Principal.RunLevel=0
$d.Settings.Enabled=$true;$d.Settings.AllowDemandStart=$true;$d.Settings.ExecutionTimeLimit='PT0S'
$d.Settings.MultipleInstances=2;$d.Settings.DisallowStartIfOnBatteries=$false;$d.Settings.StopIfGoingOnBatteries=$false
$d.Settings.StartWhenAvailable=$false
$trigger=$d.Triggers.Create(8);$trigger.Enabled=$true
$exec=$d.Actions.Create(0);$exec.Path=$exe;$exec.Arguments=$expectedArgs;$exec.WorkingDirectory=$prefix
$sddl="D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGX;;;$sid)"
$secure=Read-Host "Password for $principal (local Task Scheduler only)" -AsSecureString
$ptr=[Runtime.InteropServices.Marshal]::SecureStringToGlobalAllocUnicode($secure)
$plain=$null;$registered=$null;$heldImage=$null
try{
 try{$heldImage=[AicOsUserBootOwnerVerification]::Verify($account.Name,$env:COMPUTERNAME,$sid,$ptr,$localPrefix,('\\?\'+$localExe),$Sha256,$ApprovedLaunchHash,$ApprovedPairHash)}catch{throw ('Ordinary account batch-logon/image/receipt verification refused. Check the local password and existing Log on as a batch job right. No account right or task was changed. '+$_.Exception.Message)}
 Write-Host 'Verified exact installed image and local-approved private receipts as ordinary device owner; administrator token restored.'
 $plain=[Runtime.InteropServices.Marshal]::PtrToStringUni($ptr)
 $registered=$folder.RegisterTaskDefinition($name,$d,18,$principal,$plain,1,$sddl)
 Confirm-Exact $registered
 # The candidate image was independently verified while impersonating its
   # exact ordinary owner. Release that read handle before demand-start.
   foreach($held in @($heldImage)){$held.Dispose()};$heldImage=$null
   $scheduler=[IO.Path]::Combine([Environment]::GetFolderPath('System'),'schtasks.exe')
   & $scheduler /Run /TN ('\'+$name)
   if($LASTEXITCODE -ne 0){throw 'Scheduler rejected the exact task demand-start.'}
   $deadline=[DateTime]::UtcNow.AddSeconds(20)
   do {
     Start-Sleep -Milliseconds 200
     $registered=$folder.GetTask($name)
     if($registered.State -eq 4){break}
   }while([DateTime]::UtcNow -lt $deadline)
   Confirm-Exact $registered
   if($registered.State -ne 4){throw 'Demand-start did not remain running; inspect the device and local task history.'}
   Write-Host 'Exact ordinary-account OS-user boot task is running. Confirm the device is online in the authenticated dashboard. Actual unattended reboot is not verified.'
}catch{
 # Roll back only our newly registered, exact stopped task. Never force-stop
 # a queued/running device or delete an unrelated/mismatched definition.
 if($registered){
   try{
     $current=$folder.GetTask($name)
     Confirm-Exact $current
     if($current.State -in @(2,4)){
       Write-Warning 'The exact new task is queued or running; it was not stopped or removed. Inspect it in Task Scheduler.'
     }else{
       $folder.DeleteTask($name,0)
       Write-Warning 'Failed startup: exact newly registered stopped task removed; local installation and pairing retained.'
     }
   }catch{Write-Warning 'Automatic rollback could not verify the exact stopped task; inspect Task Scheduler. No force-stop was attempted.'}
 }
 throw
}finally{
 if($heldImage){foreach($held in @($heldImage)){$held.Dispose()}}
 $plain=$null;[Runtime.InteropServices.Marshal]::ZeroFreeGlobalAllocUnicode($ptr);$secure.Dispose()
}
