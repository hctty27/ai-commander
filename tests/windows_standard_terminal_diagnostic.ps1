
param([Parameter(Mandatory=$true)][string]$Probe)
$ErrorActionPreference='Stop'
if (-not $env:GITHUB_ACTIONS -or -not $env:RUNNER_TEMP) { throw 'disposable CI only' }
$probePath=(Resolve-Path -LiteralPath $Probe).Path
$nonce=[Guid]::NewGuid().ToString('N')
$base=Join-Path "$env:SystemDrive\" ("aic-native-probe-"+$nonce)
$userName="aic"+$nonce.Substring(0,12)
$std=$null;$local=$null;$sid=$null;$cred=$null
try {
    New-Item -ItemType Directory -Path $base | Out-Null
    $random=New-Object byte[] 32
    $rng=[Security.Cryptography.RandomNumberGenerator]::Create()
    try {$rng.GetBytes($random)} finally {$rng.Dispose()}
    $secure=ConvertTo-SecureString ([Convert]::ToBase64String($random)+'!aA1') -AsPlainText -Force
    $local=New-LocalUser -Name $userName -Password $secure -Description 'Disposable synthetic shell diagnostic' -AccountNeverExpires
    $sid=$local.SID.Value
    $users=Get-LocalGroup -SID ([Security.Principal.SecurityIdentifier]::new('S-1-5-32-545'))
    if (-not (Get-LocalGroupMember -Group $users.Name|Where-Object {$_.SID.Value -eq $sid})) {
        Add-LocalGroupMember -Group $users.Name -Member $local
    }
    $admins=Get-LocalGroup -SID ([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
    if(Get-LocalGroupMember -Group $admins.Name|Where-Object {$_.SID.Value -eq $sid}){throw 'unexpected administrator'}
    $cred=[Management.Automation.PSCredential]::new("$env:COMPUTERNAME\$userName",$secure)
    $secure=$null
    & icacls.exe $base /grant "*$($sid):(OI)(CI)M" | Out-Null
    if($LASTEXITCODE -ne 0){throw 'synthetic grant failed'}
    Copy-Item -LiteralPath $probePath -Destination (Join-Path $base 'probe.exe')
    $allowed=Join-Path $base 'Allowed'
    New-Item -ItemType Directory -Path $allowed | Out-Null
    [IO.File]::WriteAllText((Join-Path $allowed 'fixture.txt'),'SYNTHETIC FIXTURE ONLY')
    $body=@'
$ErrorActionPreference='Stop'
$base='__BASE__'
$expected='__SID__'
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
$principal=[Security.Principal.WindowsPrincipal]::new($identity)
if($identity.User.Value -ne $expected -or $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'not exact standard token'}
$report=Join-Path $base 'report.txt'
Add-Content -LiteralPath $report -Value 'PASS actual disposable standard-account token'
$env:AIC_NATIVE_PROBE_ROOT=Join-Path $base 'Allowed'
$old=$ErrorActionPreference;$ErrorActionPreference='Continue'
try {
    & (Join-Path $base 'probe.exe') --ignored --exact process::windows::standard_user_diagnostic::actual_standard_user_terminal_diagnostic --nocapture 2>&1 | ForEach-Object {Add-Content -LiteralPath $report -Value $_.ToString()}
    $code=$LASTEXITCODE
} finally {$ErrorActionPreference=$old}
exit $code
'@
    $body=$body.Replace('__BASE__',$base).Replace('__SID__',$sid)
    $scriptPath=Join-Path $base 'standard-test.ps1'
    [IO.File]::WriteAllText($scriptPath,$body,[Text.UTF8Encoding]::new($true))
    $std=Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Credential $cred -LoadUserProfile -WorkingDirectory $base -ArgumentList @('-NoProfile','-NonInteractive','-File',('"{0}"' -f $scriptPath)) -PassThru
    $null=$std.Handle
    if(-not $std.WaitForExit(180000)){throw 'bounded standard-account test timeout'}
    $report=Join-Path $base 'report.txt'
    if(Test-Path -LiteralPath $report){Get-Content -LiteralPath $report}
    if($std.ExitCode -ne 0){throw "native diagnostic executable exited $($std.ExitCode)"}
    if(-not (Select-String -LiteralPath $report -SimpleMatch 'PASS completed exact synthetic diagnostic matrix and owned cleanup')){throw 'actual diagnostic matrix missing'}
} finally {
    if($std -and -not $std.HasExited){$std.Kill();$std.WaitForExit()}
    if($sid){
        Get-CimInstance Win32_UserProfile -Filter "SID='$sid'"|Remove-CimInstance -ErrorAction SilentlyContinue
        if(Get-CimInstance Win32_UserProfile -Filter "SID='$sid'"){throw 'synthetic profile cleanup failed'}
    }
    if($local){
        Remove-LocalUser -Name $userName
        if(Get-LocalUser -Name $userName -ErrorAction SilentlyContinue){throw 'synthetic account cleanup failed'}
    }
    if(Test-Path -LiteralPath $base){Remove-Item -LiteralPath $base -Recurse -Force}
    if(Test-Path -LiteralPath $base){throw 'synthetic fixture cleanup failed'}
    Write-Output 'PASS exact disposable account/profile/fixture cleaned'
}
