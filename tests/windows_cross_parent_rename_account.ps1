param([Parameter(Mandatory=$true)][string]$Probe)
$ErrorActionPreference='Stop'
if(-not $env:GITHUB_ACTIONS -or -not $env:RUNNER_TEMP){throw 'Disposable CI only'}
$nonce=[Guid]::NewGuid().ToString('N')
$fixture=Join-Path "$env:SystemDrive\" ('aic-move-handle-'+$nonce)
$root=Join-Path $fixture 'Root'
$account='aic'+$nonce.Substring(0,12)
$cred=$null;$sid=$null;$child=$null;$failure=$null
try{
    New-Item -ItemType Directory -Path $fixture,$root | Out-Null
    $secret=[Convert]::ToBase64String([Guid]::NewGuid().ToByteArray())+'aA9!'
    $secure=ConvertTo-SecureString $secret -AsPlainText -Force;$secret=$null
    $u=New-LocalUser -Name $account -Password $secure -Description 'Disposable native cross-parent rename proof' -AccountNeverExpires
    $sid=$u.SID.Value
    $users=Get-LocalGroup -SID ([Security.Principal.SecurityIdentifier]::new('S-1-5-32-545'))
    if(-not (Get-LocalGroupMember -Group $users.Name|Where-Object {$_.SID.Value -eq $sid})){Add-LocalGroupMember -Group $users.Name -Member $u}
    $admins=Get-LocalGroup -SID ([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
    if(Get-LocalGroupMember -Group $admins.Name|Where-Object {$_.SID.Value -eq $sid}) {throw 'unexpected administrator'}
    $cred=[Management.Automation.PSCredential]::new("$env:COMPUTERNAME\$account",$secure);$secure=$null
    & icacls.exe $fixture /grant ("*$sid"+':(OI)(CI)M')|Out-Null
    if($LASTEXITCODE -ne 0){throw 'fixture ACL grant failed'}
    Copy-Item -LiteralPath $Probe -Destination (Join-Path $fixture 'probe.exe')
    $body=@'
$ErrorActionPreference='Stop'
$base='__BASE__'
$expected='__SID__'
$report=Join-Path $base 'report.txt'
$root=Join-Path $base 'Root'
$env:AIC_MOVE_HANDLE_PROBE_ROOT=$root
$env:GITHUB_ACTIONS='true'
$failed=$false
try{
    $id=[Security.Principal.WindowsIdentity]::GetCurrent()
    $p=[Security.Principal.WindowsPrincipal]::new($id)
    if($id.User.Value -ne $expected -or $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'not actual standard account'}
    Add-Content -LiteralPath $report -Value 'PASS actual normal standard account token'
    $oldError=$ErrorActionPreference
    $ErrorActionPreference='Continue'
    try {
        & (Join-Path $base 'probe.exe') native_cross_parent_no_replace_proof --ignored --nocapture --test-threads=1 2>&1 | ForEach-Object{Add-Content -LiteralPath $report -Value $_.ToString()}
        $exit=$LASTEXITCODE
    } finally { $ErrorActionPreference=$oldError }
    if($exit -ne 0){throw "Rust native handle test exited $exit"}
    if(-not (Select-String -LiteralPath $report -SimpleMatch 'test result: ok. 1 passed' -Quiet)){throw 'expected exactly one native prerequisite test executed'}
}catch{Add-Content -LiteralPath $report -Value ('FAIL '+$_.Exception.Message);$failed=$true}
finally{
    try{Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction Stop}
    catch{Add-Content -LiteralPath $report -Value 'FAIL actual owner cleanup';$failed=$true}
}
if($failed){exit 1}
exit 0
'@
    $script=Join-Path $fixture 'standard-proof.ps1'
    [IO.File]::WriteAllText($script,$body.Replace('__BASE__',$fixture).Replace('__SID__',$sid),[Text.UTF8Encoding]::new($true))
    $child=Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Credential $cred -LoadUserProfile -WorkingDirectory $fixture -ArgumentList @('-NoProfile','-NonInteractive','-File',('"{0}"' -f $script)) -PassThru
    $null=$child.Handle
    if(-not $child.WaitForExit(90000)){throw 'native probe timeout'}
    Get-Content -LiteralPath (Join-Path $fixture 'report.txt')
    if($null -eq $child.ExitCode -or $child.ExitCode -ne 0){throw 'native standard-account probe failed'}
    Write-Output 'PASS standard account probe exited zero'
}catch{$failure=$_.Exception.Message;Write-Output ('FAIL '+$failure)}
finally{
    if($child -and -not $child.HasExited){Stop-Process -Id $child.Id -Force;$null=$child.WaitForExit(10000)}
    if($sid){
        # Exact synthetic owner only. No account/password outside fixture.
        Get-CimInstance Win32_Process|ForEach-Object{
            try{if((Invoke-CimMethod -InputObject $_ -MethodName GetOwnerSid -ErrorAction Stop).Sid -eq $sid){Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue}}catch{}
        }
        if(Test-Path -LiteralPath $root){
            $cleanup=Join-Path $fixture 'owner-cleanup.ps1'
            [IO.File]::WriteAllText($cleanup,('$ErrorActionPreference="Stop"; Remove-Item -LiteralPath "'+$root+'" -Recurse -Force; if(Test-Path -LiteralPath "'+$root+'"){exit 1}; exit 0'),[Text.UTF8Encoding]::new($true))
            $owner=Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Credential $cred -LoadUserProfile -WorkingDirectory $fixture -ArgumentList @('-NoProfile','-NonInteractive','-File',('"{0}"' -f $cleanup)) -PassThru
            $null=$owner.Handle
            if(-not $owner.WaitForExit(30000)){Stop-Process -Id $owner.Id -Force;$failure='actual owner cleanup timeout'}
            elseif($null -eq $owner.ExitCode -or $owner.ExitCode -ne 0){$failure='actual owner cleanup failed'}
        }
        if(Test-Path -LiteralPath $root){$failure='synthetic protected root retained'}
        else{Write-Output 'PASS actual owner synthetic root absent'}
        if(Get-LocalUser -SID ([Security.Principal.SecurityIdentifier]::new($sid)) -ErrorAction SilentlyContinue){Remove-LocalUser -SID ([Security.Principal.SecurityIdentifier]::new($sid))}
        $profile=Get-CimInstance Win32_UserProfile -Filter "SID='$sid'"
        if($profile){Remove-CimInstance -InputObject $profile}
        if((Get-LocalUser -SID ([Security.Principal.SecurityIdentifier]::new($sid)) -ErrorAction SilentlyContinue) -or (Get-CimInstance Win32_UserProfile -Filter "SID='$sid'")){$failure='synthetic account/profile retained'}
        else{Write-Output 'PASS synthetic account/profile removed'}
    }
    if(Test-Path -LiteralPath $fixture){Remove-Item -LiteralPath $fixture -Recurse -Force -ErrorAction SilentlyContinue}
    if(Test-Path -LiteralPath $fixture){$failure='synthetic fixture retained'}
    else{Write-Output 'PASS synthetic fixture removed'}
}
if($failure){throw $failure}
