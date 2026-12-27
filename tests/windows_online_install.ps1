# Native Windows CI, actual published package, no production pairing.
param([string]$Installer = 'scripts/install-remote-windows.ps1')
$ErrorActionPreference='Stop'
if (-not $env:GITHUB_ACTIONS -or -not $env:RUNNER_TEMP) { throw 'Disposable CI runner required.' }
$installerPath=(Resolve-Path -LiteralPath $Installer).Path
$nonce=[Guid]::NewGuid().ToString('N')
$base=Join-Path "$env:SystemDrive\" ("aic-online-$nonce")
$userName="aic"+$nonce.Substring(0,12)
$sid=$null; $standard=$null; $cred=$null; $failure=$null
function Check([bool]$ok,[string]$label) { if(-not $ok){throw $label}; Write-Host "PASS $label" }
try {
    New-Item -ItemType Directory -Path $base | Out-Null
    $copy=Join-Path $base 'installer.ps1'
    Copy-Item -LiteralPath $installerPath -Destination $copy
    $elevated=$false
    try { & $copy -InstallOnly -Root (Join-Path $base 'ElevatedRoot') -Prefix (Join-Path $base 'Elevated') }
    catch { $elevated=$_.Exception.Message.Contains('non-administrator') }
    Check ($elevated -and -not(Test-Path (Join-Path $base 'ElevatedRoot'))) 'elevated wrapper refused before mutation'
    $random=New-Object byte[] 32
    $rng=[Security.Cryptography.RandomNumberGenerator]::Create()
    try {$rng.GetBytes($random)} finally {$rng.Dispose()}
    $secure=ConvertTo-SecureString ([Convert]::ToBase64String($random)+'!aA1') -AsPlainText -Force
    $local=New-LocalUser -Name $userName -Password $secure -Description 'Disposable online installation fixture' -AccountNeverExpires
    $sid=$local.SID.Value
    $users=Get-LocalGroup -SID ([Security.Principal.SecurityIdentifier]::new('S-1-5-32-545'))
    if(-not(Get-LocalGroupMember -Group $users.Name | Where-Object {$_.SID.Value -eq $sid})){Add-LocalGroupMember -Group $users.Name -Member $local}
    $admins=Get-LocalGroup -SID ([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
    Check (-not(Get-LocalGroupMember -Group $admins.Name | Where-Object {$_.SID.Value -eq $sid})) 'ordinary fixture account'
    $cred=[Management.Automation.PSCredential]::new("$env:COMPUTERNAME\$userName",$secure); $secure=$null
    & icacls.exe $base /grant "*$($sid):(OI)(CI)M" | Out-Null
    if($LASTEXITCODE -ne 0){throw 'fixture access grant failed'}
    $body=@'
$ErrorActionPreference='Stop'
$base='__BASE__'
$expectedSid='__SID__'
$installer=Join-Path $base 'installer.ps1'
$report=Join-Path $base 'report.txt'
function FileSha256([string]$file) {
    $algorithm = [Security.Cryptography.SHA256]::Create()
    try {
        $stream = [IO.File]::Open($file,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
        try { return [BitConverter]::ToString($algorithm.ComputeHash($stream)).Replace('-','').ToLowerInvariant() }
        finally { $stream.Dispose() }
    } finally { $algorithm.Dispose() }
}
function Check([bool]$ok,[string]$label){if(-not $ok){throw $label}; Add-Content -LiteralPath $report -Value "PASS $label"}
function ExpectFailure([scriptblock]$run,[string]$message,[string]$label){
    $ok=$false
    try{& $run}catch{
        $ok=$_.Exception.Message.Contains($message)
        if(-not $ok){
            Add-Content -LiteralPath $report -Value ('DETAIL '+$_.Exception.GetType().FullName+': '+$_.Exception.Message)
            Add-Content -LiteralPath $report -Value ('POSITION '+$_.InvocationInfo.PositionMessage)
            Add-Content -LiteralPath $report -Value ('STACK '+$_.ScriptStackTrace)
        }
    }
    if(-not $ok){Add-Content -LiteralPath $report -Value ('EXPECTED '+$message)}
    Check $ok $label
}
$env:AIC_ONLINE_INSTALL_TEST_ANSWER='CANCEL'
function Read-Host {param($Prompt) return $env:AIC_ONLINE_INSTALL_TEST_ANSWER}
$prefix=$null
$root=$null
$bad=Join-Path $base 'bad.zip'
$exit=0
try {
    $id=[Security.Principal.WindowsIdentity]::GetCurrent()
    $principal=[Security.Principal.WindowsPrincipal]::new($id)
    Check ($id.User.Value -eq $expectedSid -and -not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) 'standard account actual token'
    Add-Content -LiteralPath $report -Value ('PROFILE env='+$env:USERPROFILE+' known='+[Environment]::GetFolderPath('UserProfile'))
    Add-Content -LiteralPath $report -Value ('LOCALAPPDATA env='+$env:LOCALAPPDATA+' known='+[Environment]::GetFolderPath('LocalApplicationData'))
    Add-Content -LiteralPath $report -Value ('PLATFORM os='+$env:OS+' arch='+$env:PROCESSOR_ARCHITECTURE+' x64='+[Environment]::Is64BitProcess+' adminSID='+@($id.Groups | Where-Object {$_.Value -eq 'S-1-5-32-544'}).Count)
    # Start-Process with alternate credentials inherits the runner environment.
    # Bind this synthetic process to the profile belonging to its actual token;
    # never use the parent administrator's directory as the installation target.
    $ownProfile=[Environment]::GetFolderPath('UserProfile')
    $accountName=$id.Name.Split('\')[-1]
    Check (-not [string]::IsNullOrWhiteSpace($ownProfile) -and
        (Split-Path -Path $ownProfile -Leaf) -ieq $accountName -and
        $ownProfile -ine $env:USERPROFILE -and
        (Test-Path -LiteralPath $ownProfile -PathType Container)) 'actual standard-account personal profile'
    $ownLocal=Join-Path $ownProfile 'AppData\Local'
    $knownLocal=[Environment]::GetFolderPath('LocalApplicationData')
    Check ([string]::IsNullOrEmpty($knownLocal) -or $knownLocal -ieq $ownLocal) 'local application data belongs to standard account'
    $ownTemp=Join-Path $ownLocal 'Temp'
    foreach($directory in @((Join-Path $ownProfile 'AppData'),$ownLocal,$ownTemp)){
        if(-not(Test-Path -LiteralPath $directory)){New-Item -ItemType Directory -Path $directory | Out-Null}
    }
    $env:USERPROFILE=$ownProfile
    $env:LOCALAPPDATA=$ownLocal
    $env:TEMP=$ownTemp
    $env:TMP=$ownTemp
    $prefix=Join-Path $env:LOCALAPPDATA 'aic-online-test'
    $root=Join-Path $env:USERPROFILE 'aic-online-allowed'
    ExpectFailure {& $installer -Root $root -Prefix $prefix -Name 'synthetic' -InstallOnly} 'Cancelled' 'cancel refuses before download'
    Check (-not(Test-Path $root) -and -not(Test-Path $prefix)) 'cancel no state changes'
    $env:AIC_ONLINE_INSTALL_TEST_ANSWER='INSTALL'
    [IO.File]::WriteAllBytes($bad,[byte[]](1,2,3,4))
    ExpectFailure {& $installer -Root $root -Prefix $prefix -Name 'synthetic' -InstallOnly -PackageFile $bad} 'checksum mismatch' 'bad package refused'
    Check (-not(Test-Path $root) -and -not(Test-Path $prefix)) 'bad package no state changes'
    ExpectFailure {& $installer -Root $root -Prefix (Join-Path $root 'Overlap') -Name 'synthetic' -InstallOnly} 'must not overlap' 'overlap refused'
    Check (-not(Test-Path $root)) 'overlap no state changes'
    # Actual HTTPS download uses the installed wrapper's fixed published package URL and digest.
    # InstallOnly deliberately performs no connection or pairing with the production relay.
    & $installer -Root $root -Prefix $prefix -Name 'synthetic-online-ci' -InstallOnly
    $agent=Join-Path $prefix 'agent.exe'
    $launch=Join-Path $prefix 'launch.json'
    Check ((Test-Path $agent -PathType Leaf) -and (Test-Path $launch -PathType Leaf)) 'actual published artifact installed'
    $hash=(FileSha256 $agent)
    $conf=(FileSha256 $launch)
    Check (-not(Test-Path (Join-Path $prefix 'state\credential.json'))) 'no auto-pair or production call'
    ExpectFailure {& $installer -Root $root -Prefix $prefix -Name 'synthetic' -InstallOnly} 'already exists' 'existing install refused'
    Check ((FileSha256 $agent) -eq $hash -and (FileSha256 $launch) -eq $conf) 'installed artifact and config preserved'
    Check (@(Get-ChildItem -LiteralPath $env:LOCALAPPDATA -Filter 'aic-download-*').Count -eq 0) 'temporary package removed'
} catch {
    Add-Content -LiteralPath $report -Value ('FAIL '+$_.Exception.Message);$exit=1
} finally {
    Remove-Item Env:AIC_ONLINE_INSTALL_TEST_ANSWER -ErrorAction SilentlyContinue
    foreach($p in @($prefix,$root)){
        if($p -and (Test-Path -LiteralPath $p)){Remove-Item -LiteralPath $p -Recurse -Force}
    }
}
exit $exit
'@
    $worker=Join-Path $base 'worker.ps1'
    [IO.File]::WriteAllText($worker,$body.Replace('__BASE__',$base).Replace('__SID__',$sid),[Text.UTF8Encoding]::new($true))
    $standard=Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Credential $cred -LoadUserProfile -WorkingDirectory $base -ArgumentList @('-NoProfile','-NonInteractive','-File',('"{0}"' -f $worker)) -PassThru
    if(-not $standard.WaitForExit(240000)){throw 'standard fixture deadline expired'}
    Get-Content -LiteralPath (Join-Path $base 'report.txt')
    Check ($standard.ExitCode -eq 0) 'standard account online installer regression'
} catch {$failure=$_.Exception.Message}
finally {
    if($standard -and -not $standard.HasExited){Stop-Process -Id $standard.Id -Force;[void]$standard.WaitForExit(10000)}
    if($sid){
        Get-CimInstance Win32_UserProfile -Filter "SID='$sid'" | Remove-CimInstance -ErrorAction SilentlyContinue
        Remove-LocalUser -SID ([Security.Principal.SecurityIdentifier]::new($sid)) -ErrorAction SilentlyContinue
        Check (-not(Get-LocalUser -SID ([Security.Principal.SecurityIdentifier]::new($sid)) -ErrorAction SilentlyContinue)) 'disposable account removed'
        Check (-not(Get-CimInstance Win32_UserProfile -Filter "SID='$sid'")) 'disposable profile removed'
    }
    if(Test-Path -LiteralPath $base){Remove-Item -LiteralPath $base -Recurse -Force}
}
if($failure){throw $failure}
