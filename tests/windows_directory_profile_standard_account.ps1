param([Parameter(Mandatory=$true)][string]$Driver,
      [Parameter(Mandatory=$true)][string]$Profile,
      [Parameter(Mandatory=$true)][string]$Upstream,
      [Parameter(Mandatory=$true)][string]$Evidence)
$ErrorActionPreference='Stop'
if(-not $env:GITHUB_ACTIONS -or -not $env:RUNNER_TEMP){throw 'disposable CI only'}
$driverPath=(Resolve-Path -LiteralPath $Driver).Path
$profilePath=(Resolve-Path -LiteralPath $Profile).Path
$up=(Resolve-Path -LiteralPath $Upstream).Path
$reference=(Resolve-Path -LiteralPath 'tests/windows_directory_profile_reference.mjs').Path
$harness=(Resolve-Path -LiteralPath 'tests/windows_directory_profile.py').Path
$node=(Get-Command node).Source
$python=(Get-Command python).Source
$evidencePath=(Resolve-Path -LiteralPath $Evidence).Path
$nonce=[Guid]::NewGuid().ToString('N')
$base=Join-Path "$env:SystemDrive\" ("aic-win-file-bench-"+$nonce)
$userName="aic"+$nonce.Substring(0,12)
$std=$null;$local=$null;$sid=$null;$cred=$null
$failed=$false
try{
    New-Item -ItemType Directory -Path $base | Out-Null
    $random=New-Object byte[] 32
    $rng=[Security.Cryptography.RandomNumberGenerator]::Create()
    try{$rng.GetBytes($random)}finally{$rng.Dispose()}
    $secure=ConvertTo-SecureString ([Convert]::ToBase64String($random)+'!aA1') -AsPlainText -Force
    $local=New-LocalUser -Name $userName -Password $secure -Description 'Disposable synthetic file benchmark' -AccountNeverExpires
    $sid=$local.SID.Value
    $users=Get-LocalGroup -SID ([Security.Principal.SecurityIdentifier]::new('S-1-5-32-545'))
    if(-not (Get-LocalGroupMember -Group $users.Name | Where-Object {$_.SID.Value -eq $sid})){
        Add-LocalGroupMember -Group $users.Name -Member $local
    }
    $admins=Get-LocalGroup -SID ([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
    if(Get-LocalGroupMember -Group $admins.Name | Where-Object {$_.SID.Value -eq $sid}){throw 'unexpected administrator'}
    $cred=[Management.Automation.PSCredential]::new("$env:COMPUTERNAME\$userName",$secure)
    $secure=$null
    & icacls.exe $base /grant "*$($sid):(OI)(CI)M" | Out-Null
    if($LASTEXITCODE -ne 0){throw 'synthetic fixture grant failed'}
    $driverHash=(Get-FileHash -LiteralPath $driverPath -Algorithm SHA256).Hash
    $profileHash=(Get-FileHash -LiteralPath $profilePath -Algorithm SHA256).Hash
    $nodeHash=(Get-FileHash -LiteralPath $node -Algorithm SHA256).Hash
    $refHash=(Get-FileHash -LiteralPath $reference -Algorithm SHA256).Hash
    $pythonHash=(Get-FileHash -LiteralPath $harness -Algorithm SHA256).Hash
    $handlerHash=(Get-FileHash -LiteralPath (Join-Path $up 'dist\handlers\filesystem-handlers.js') -Algorithm SHA256).Hash
    $toolHash=(Get-FileHash -LiteralPath (Join-Path $up 'dist\tools\filesystem.js') -Algorithm SHA256).Hash
    Copy-Item -LiteralPath $driverPath -Destination (Join-Path $base 'rust-driver.exe')
    Copy-Item -LiteralPath $profilePath -Destination (Join-Path $base 'rust-profile.exe')
    Copy-Item -LiteralPath $reference -Destination (Join-Path $base 'reference.mjs')
    Copy-Item -LiteralPath $harness -Destination (Join-Path $base 'benchmark.py')
    if((Get-FileHash -LiteralPath (Join-Path $base 'rust-driver.exe') -Algorithm SHA256).Hash -cne $driverHash -or
       (Get-FileHash -LiteralPath (Join-Path $base 'rust-profile.exe') -Algorithm SHA256).Hash -cne $profileHash -or
       (Get-FileHash -LiteralPath (Join-Path $base 'reference.mjs') -Algorithm SHA256).Hash -cne $refHash -or
       (Get-FileHash -LiteralPath (Join-Path $base 'benchmark.py') -Algorithm SHA256).Hash -cne $pythonHash){throw 'copy hash mismatch'}
    if($driverHash -ceq $nodeHash -or $profileHash -ceq $driverHash -or $profileHash -ceq $nodeHash){throw 'binary identity collision'}
    Write-Output "BUILD/COPY SHA256 driver=$driverHash profile=$profileHash node=$nodeHash reference=$refHash harness=$pythonHash handler=$handlerHash filesystem=$toolHash"
    $body=@'
$ErrorActionPreference='Stop'
$base='__BASE__'
$expected='__SID__'
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
$principal=[Security.Principal.WindowsPrincipal]::new($identity)
if($identity.User.Value -ne $expected -or $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'not exact standard token'}
$report=Join-Path $base 'report.txt'
Add-Content -LiteralPath $report -Value 'PASS actual exact standard account and no administrator token'
function Hash([string]$path){
    $sha=[Security.Cryptography.SHA256]::Create()
    $stream=[IO.File]::OpenRead($path)
    try{return ([BitConverter]::ToString($sha.ComputeHash($stream))).Replace('-','')}
    finally{$stream.Dispose();$sha.Dispose()}
}
if((Hash (Join-Path $base 'benchmark.py')) -cne '__PYHASH__'){throw 'copied harness mismatch at real standard account'}
Add-Content -LiteralPath $report -Value 'PASS actual standard account copied harness SHA256'
$old=$ErrorActionPreference;$ErrorActionPreference='Continue'
try{
    & '__PYTHON__' -u (Join-Path $base 'benchmark.py') $base (Join-Path $base 'rust-driver.exe') (Join-Path $base 'rust-profile.exe') '__NODE__' (Join-Path $base 'reference.mjs') '__UP__' (Join-Path $base 'summary.json') '__DRIVERHASH__' '__PROFILEHASH__' '__NODEHASH__' '__REFHASH__' '__HANDLERHASH__' '__TOOLHASH__' 2>&1 |
      ForEach-Object {Add-Content -LiteralPath $report -Value $_.ToString()}
    $code=$LASTEXITCODE
}finally{$ErrorActionPreference=$old}
exit $code
'@
    $body=$body.Replace('__BASE__',$base).Replace('__SID__',$sid).Replace('__PYTHON__',$python).Replace('__NODE__',$node).Replace('__UP__',$up).Replace('__PYHASH__',$pythonHash).Replace('__DRIVERHASH__',$driverHash).Replace('__PROFILEHASH__',$profileHash).Replace('__NODEHASH__',$nodeHash).Replace('__REFHASH__',$refHash).Replace('__HANDLERHASH__',$handlerHash).Replace('__TOOLHASH__',$toolHash)
    $script=Join-Path $base 'standard-benchmark.ps1'
    [IO.File]::WriteAllText($script,$body,[Text.UTF8Encoding]::new($true))
    $std=Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Credential $cred -LoadUserProfile -WorkingDirectory $base -ArgumentList @('-NoProfile','-NonInteractive','-File',('"{0}"' -f $script)) -PassThru
    $null=$std.Handle
    if(-not $std.WaitForExit(600000)){throw 'bounded standard account benchmark timeout'}
    if($std.ExitCode -ne 0){throw "standard account benchmark failed $($std.ExitCode)"}
    if(-not (Test-Path -LiteralPath (Join-Path $base 'summary.json'))){throw 'actual benchmark summary missing'}
}
catch{$failed=$true;Write-Output ("FAIL "+$_.Exception.Message)}
finally{
    if($std -and -not $std.HasExited){$std.Kill();$std.WaitForExit()}
    foreach($name in @('report.txt','summary.json')){
        $source=Join-Path $base $name
        if(Test-Path -LiteralPath $source){Copy-Item -LiteralPath $source -Destination (Join-Path $evidencePath $name)}
    }
    if(Test-Path -LiteralPath (Join-Path $evidencePath 'report.txt')){Get-Content -LiteralPath (Join-Path $evidencePath 'report.txt')}
    if($sid){
        Get-CimInstance Win32_UserProfile -Filter "SID='$sid'" | Remove-CimInstance -ErrorAction SilentlyContinue
        if(Get-CimInstance Win32_UserProfile -Filter "SID='$sid'"){$failed=$true;Write-Output 'FAIL synthetic profile cleanup'}
    }
    if($local){Remove-LocalUser -Name $userName;if(Get-LocalUser -Name $userName -ErrorAction SilentlyContinue){$failed=$true;Write-Output 'FAIL synthetic account cleanup'}}
    if(Test-Path -LiteralPath $base){Remove-Item -LiteralPath $base -Recurse -Force -ErrorAction SilentlyContinue}
    if(Test-Path -LiteralPath $base){$failed=$true;Write-Output 'FAIL synthetic fixture cleanup'}
    if(-not $failed){Write-Output 'PASS exact disposable account/profile/fixture removed'}
}
if($failed){throw 'native benchmark or cleanup failed'}
