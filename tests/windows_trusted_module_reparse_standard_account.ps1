
param([Parameter(Mandatory=$true)][string]$Probe)
$ErrorActionPreference='Stop'
if(-not $env:GITHUB_ACTIONS -or -not $env:RUNNER_TEMP){throw 'disposable CI only'}
$probePath=(Resolve-Path -LiteralPath $Probe).Path
$nonce=[Guid]::NewGuid().ToString('N')
$base=Join-Path "$env:SystemDrive\" ("aic-reparse-"+$nonce)
$userName="aic"+$nonce.Substring(0,12)
$std=$null;$local=$null;$sid=$null;$cred=$null
$failures=[Collections.Generic.List[string]]::new()
$removed=$false;$created=$false
function Invoke-Controller([string]$test) {
    $old=$ErrorActionPreference;$ErrorActionPreference='Continue'
    try {
        $out=& $probePath --ignored --exact ("process::windows::standard_reparse_probe::"+$test) --nocapture 2>&1 | Out-String
        $script:controllerCode=$LASTEXITCODE
        Write-Output $out
        if($test -eq 'controller_prepare_reparse_fixture' -and -not $out.Contains('PASS controller created real same-fixture directory junction')){throw 'actual controller preparation marker missing'}
        if($test -eq 'controller_remove_reparse_fixture' -and -not ($out.Contains('PASS controller removed only reparse fixture; target unchanged') -or (-not $created -and $out.Contains('OBS controller no junction to remove')))){throw 'actual controller cleanup marker missing'}
    } finally {$ErrorActionPreference=$old}
    if($script:controllerCode -ne 0){throw "controller $test exited $script:controllerCode"}
}
try {
    New-Item -ItemType Directory -Path $base|Out-Null
    $env:AIC_NATIVE_REPARSE_FIXTURE=$base
    $random=New-Object byte[] 32
    $rng=[Security.Cryptography.RandomNumberGenerator]::Create()
    try{$rng.GetBytes($random)}finally{$rng.Dispose()}
    $secure=ConvertTo-SecureString ([Convert]::ToBase64String($random)+'!aA1') -AsPlainText -Force
    $local=New-LocalUser -Name $userName -Password $secure -Description 'Disposable native reparse fixture' -AccountNeverExpires
    $sid=$local.SID.Value
    $users=Get-LocalGroup -SID ([Security.Principal.SecurityIdentifier]::new('S-1-5-32-545'))
    if(-not (Get-LocalGroupMember -Group $users.Name|Where-Object {$_.SID.Value -eq $sid})){
        Add-LocalGroupMember -Group $users.Name -Member $local
    }
    $admins=Get-LocalGroup -SID ([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
    if(Get-LocalGroupMember -Group $admins.Name|Where-Object {$_.SID.Value -eq $sid}){throw 'unexpected administrator'}
    $cred=[Management.Automation.PSCredential]::new("$env:COMPUTERNAME\$userName",$secure)
    $secure=$null
    & icacls.exe $base /grant "*$($sid):(OI)(CI)M" |Out-Null
    if($LASTEXITCODE -ne 0){throw 'synthetic ACL grant failed'}
    Copy-Item -LiteralPath $probePath -Destination (Join-Path $base 'probe.exe')
    Invoke-Controller 'controller_prepare_reparse_fixture';$created=$true
    $body=@'
$ErrorActionPreference='Stop'
$base='__BASE__'
$expected='__SID__'
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
$principal=[Security.Principal.WindowsPrincipal]::new($identity)
if($identity.User.Value -ne $expected -or $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'not actual standard account'}
$report=Join-Path $base 'report.txt'
Add-Content -LiteralPath $report -Value 'PASS actual non-admin disposable reparse gate token'
$env:AIC_NATIVE_REPARSE_FIXTURE=$base
$old=$ErrorActionPreference;$ErrorActionPreference='Continue'
try {
    & (Join-Path $base 'probe.exe') --ignored --exact process::windows::standard_reparse_probe::standard_account_reparse_gate --nocapture 2>&1 |ForEach-Object {Add-Content -LiteralPath $report -Value $_.ToString()}
    $code=$LASTEXITCODE
}finally{$ErrorActionPreference=$old}
exit $code
'@
    $body=$body.Replace('__BASE__',$base).Replace('__SID__',$sid)
    $scriptPath=Join-Path $base 'standard-test.ps1'
    [IO.File]::WriteAllText($scriptPath,$body,[Text.UTF8Encoding]::new($true))
    $std=Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Credential $cred -LoadUserProfile -WorkingDirectory $base -ArgumentList @('-NoProfile','-NonInteractive','-File',('"{0}"' -f $scriptPath)) -PassThru
    $null=$std.Handle
    if(-not $std.WaitForExit(30000)){throw 'bounded standard-account reparse gate timed out'}
    $report=Join-Path $base 'report.txt'
    if(Test-Path -LiteralPath $report){Get-Content -LiteralPath $report}
    if($std.ExitCode -ne 0){throw 'standard-account reparse gate failed'}
    if(-not (Select-String -LiteralPath $report -SimpleMatch 'PASS standard account verified reparse attribute and same target file ID; product refused redirected module path')){throw 'actual reparse proof missing'}
} catch {$failures.Add($_.Exception.Message)} finally {
    if($std -and -not $std.HasExited){try{$std.Kill();$std.WaitForExit()}catch{$failures.Add('standard process cleanup failed')}}
    if(Test-Path -LiteralPath $base){
        try{Invoke-Controller 'controller_remove_reparse_fixture';if(Get-Item -LiteralPath (Join-Path $base 'Windows\System32\WindowsPowerShell\v1.0\Modules') -Force -ErrorAction SilentlyContinue){throw 'junction remains'};$removed=$true}catch{$failures.Add('exact junction cleanup failed; no recursive removal')}
    }
    if($sid){try{
        Get-CimInstance Win32_UserProfile -Filter "SID='$sid'"|Remove-CimInstance -ErrorAction SilentlyContinue
        if(Get-CimInstance Win32_UserProfile -Filter "SID='$sid'"){throw 'profile retained'}
        Write-Output 'PASS disposable profile removed'
    }catch{$failures.Add('synthetic profile cleanup failed')}}
    if($local){try{
        Remove-LocalUser -Name $userName
        if(Get-LocalUser -Name $userName -ErrorAction SilentlyContinue){throw 'account retained'}
        Write-Output 'PASS disposable account removed'
    }catch{$failures.Add('synthetic account cleanup failed')}}
    if($removed){try{
        Remove-Item -LiteralPath $base -Recurse -Force
        if(Test-Path -LiteralPath $base){throw 'fixture retained'}
        Write-Output 'PASS disposable reparse fixture removed'
    }catch{$failures.Add('fixture cleanup failed')}}
    Remove-Item Env:AIC_NATIVE_REPARSE_FIXTURE -ErrorAction SilentlyContinue
}
if($failures.Count){foreach($failure in $failures){Write-Output ("FAIL reparse gate "+$failure)};throw 'reparse gate failed'}
