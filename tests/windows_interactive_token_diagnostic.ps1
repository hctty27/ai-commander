# Read-only current-token diagnostic; ephemeral hosted runner task only.
$ErrorActionPreference='Stop'
if(!$env:GITHUB_ACTIONS -or !$env:RUNNER_TEMP){throw 'Disposable hosted runner only'}
$id=[Security.Principal.WindowsIdentity]::GetCurrent()
$p=[Security.Principal.WindowsPrincipal]::new($id)
$sid=$id.User.Value
if(!$p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -or $sid -in @('S-1-5-18','S-1-5-19','S-1-5-20')){throw 'Actual hosted administrator-member account required'}
$membership=[bool](Get-LocalGroupMember -SID 'S-1-5-32-544'|Where-Object {$_.SID.Value -ceq $sid})
$uac=(Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name EnableLUA).EnableLUA
$nonce=[Guid]::NewGuid().ToString('N')
$base=Join-Path "$env:SystemDrive\" ('aic-token-diagnostic-'+$nonce)
$name='AI-Commander-Test-Token-'+$nonce
$svc=New-Object -ComObject Schedule.Service;$svc.Connect();$folder=$svc.GetFolder('\')
function FindTask{try{return $folder.GetTask($name)}catch{if($_.Exception.HResult -ne -2147024894){throw};return $null}}
$failure=$null
try{
    if(FindTask){throw 'Unexpected exact fixture task already exists'}
    New-Item -ItemType Directory -Path $base|Out-Null
    & icacls.exe $base /grant "*$($sid):(OI)(CI)M"|Out-Null
    if($LASTEXITCODE -ne 0){throw 'Exact fixture path ACL failed'}
    $code=@'
using System;
using System.Runtime.InteropServices;
using System.ComponentModel;
public static class ReadTokenFacts {
 [DllImport("advapi32.dll",SetLastError=true)] static extern bool GetTokenInformation(IntPtr token,int cls,IntPtr buffer,int size,out int used);
 [DllImport("advapi32.dll",SetLastError=true)] static extern IntPtr GetSidSubAuthorityCount(IntPtr sid);
 [DllImport("advapi32.dll",SetLastError=true)] static extern IntPtr GetSidSubAuthority(IntPtr sid,uint index);
 public static int Info(IntPtr token,int cls){
  int n;GetTokenInformation(token,cls,IntPtr.Zero,0,out n);
  if(n<4||n>65536)throw new Win32Exception();
  IntPtr p=Marshal.AllocHGlobal(n);
  try{
   if(!GetTokenInformation(token,cls,p,n,out n))throw new Win32Exception();
   if(cls!=25)return Marshal.ReadInt32(p);
   IntPtr sid=Marshal.ReadIntPtr(p);
   byte count=Marshal.ReadByte(GetSidSubAuthorityCount(sid));
   if(count==0)throw new InvalidOperationException("Invalid integrity SID");
   return Marshal.ReadInt32(GetSidSubAuthority(sid,(uint)count-1));
  }finally{Marshal.FreeHGlobal(p);}
 }
}
'@
    $codePath=Join-Path $base 'token.cs';[IO.File]::WriteAllText($codePath,$code)
    Add-Type -LiteralPath $codePath
    Write-Output ("PARENT local-admin-member={0} role-active-admin={1} elevation-type={2} elevated={3} integrity-rid=0x{4:x} EnableLUA={5}" -f $membership,$p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator),[ReadTokenFacts]::Info($id.Token,18),[ReadTokenFacts]::Info($id.Token,20),[ReadTokenFacts]::Info($id.Token,25),$uac)
    $worker=@'
$ErrorActionPreference='Stop'
$base='__BASE__';$expected='__SID__'
try{
    Add-Type -LiteralPath (Join-Path $base 'token.cs')
    $id=[Security.Principal.WindowsIdentity]::GetCurrent()
    $p=[Security.Principal.WindowsPrincipal]::new($id)
    $facts=[ordered]@{
      sid_matches=$id.User.Value -ceq $expected
      enabled_administrator=$p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
      elevation_type=[ReadTokenFacts]::Info($id.Token,18)
      token_elevated=[ReadTokenFacts]::Info($id.Token,20)
      integrity_rid=[ReadTokenFacts]::Info($id.Token,25)
    }
    [IO.File]::WriteAllText((Join-Path $base 'facts.json'),($facts|ConvertTo-Json -Compress))
}catch{[IO.File]::WriteAllText((Join-Path $base 'failure'),$_.Exception.Message);exit 1}
'@
    $worker=$worker.Replace('__BASE__',$base).Replace('__SID__',$sid)
    $path=Join-Path $base 'worker.ps1';[IO.File]::WriteAllText($path,$worker,[Text.UTF8Encoding]::new($true))
    $d=$svc.NewTask(0);$d.Principal.UserId=$sid;$d.Principal.LogonType=3;$d.Principal.RunLevel=0
    $d.Settings.Enabled=$true;$d.Settings.AllowDemandStart=$true;$d.Settings.ExecutionTimeLimit='PT1M';$d.Settings.MultipleInstances=2
    $exec=$d.Actions.Create(0);$exec.Path=[IO.Path]::Combine([Environment]::GetFolderPath('System'),'WindowsPowerShell\v1.0\powershell.exe')
    $exec.Arguments='-NoProfile -NonInteractive -File "'+$path+'"';$exec.WorkingDirectory=$base
    $task=$folder.RegisterTaskDefinition($name,$d,2,$id.Name,$null,3,$null)
    if($task.Definition.Principal.LogonType -ne 3 -or $task.Definition.Principal.RunLevel -ne 0 -or $task.Definition.Actions.Count -ne 1 -or $task.Definition.Actions.Item(1).Arguments -cne $exec.Arguments){throw 'Unexpected actual test task definition'}
    $null=$task.Run($null)
    $end=[DateTime]::UtcNow.AddSeconds(30)
    do{
        if(Test-Path -LiteralPath (Join-Path $base 'failure')){throw [IO.File]::ReadAllText((Join-Path $base 'failure'))}
        if(Test-Path -LiteralPath (Join-Path $base 'facts.json')){break}
        Start-Sleep -Milliseconds 100
    }while([DateTime]::UtcNow -lt $end)
    if(!(Test-Path -LiteralPath (Join-Path $base 'facts.json'))){throw 'No actual interactive token observation'}
    $facts=Get-Content -LiteralPath (Join-Path $base 'facts.json') -Raw|ConvertFrom-Json
    $facts|ConvertTo-Json -Compress
    if($facts.sid_matches -and -not $facts.enabled_administrator -and $facts.elevation_type -eq 3 -and $facts.token_elevated -eq 0 -and $facts.integrity_rid -lt 0x3000){Write-Output 'RESULT genuine actual filtered interactive token'}
    else{Write-Output 'RESULT hosted interactive task does not provide a verified genuine low token. No product was executed.'}
}catch{$failure=$_.Exception.Message}
finally{
    $task=FindTask
    if($task){
        $end=[DateTime]::UtcNow.AddSeconds(15)
        do{$task=FindTask;if($task.State -eq 3){break};Start-Sleep -Milliseconds 100}while([DateTime]::UtcNow -lt $end)
        if($task.State -eq 3 -and $task.Definition.Actions.Count -eq 1 -and $task.Definition.Actions.Item(1).Arguments -ceq $exec.Arguments){$folder.DeleteTask($name,0)}
        else{$failure='Exact diagnostic task retained; no force stop'}
    }
    if(-not(FindTask) -and (Test-Path -LiteralPath $base)){Remove-Item -LiteralPath $base -Recurse -Force}
    if(Test-Path -LiteralPath $base){$failure='Exact diagnostic fixture retained'}
}
if($failure){throw $failure}
