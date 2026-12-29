# Future-only lifecycle gates: actual ordinary account, no producer or runtime yet.
$ErrorActionPreference='Stop'
if(-not $env:GITHUB_ACTIONS -or -not $env:RUNNER_TEMP){throw 'Disposable CI runner required'}
$source=(Resolve-Path 'scripts/install-remote-windows-os-user-final-candidate.ps1').Path
$nonce=[Guid]::NewGuid().ToString('N')
$base=Join-Path "$env:SystemDrive\" ('aic-lifecycle-'+$nonce);$user='aic'+$nonce.Substring(0,12)
$sid=$null;$local=$null;$worker=$null
$utf8=[Text.UTF8Encoding]::new($false)
try{
    New-Item -ItemType Directory -Path $base|Out-Null
    $random=New-Object byte[] 32;$rng=[Security.Cryptography.RandomNumberGenerator]::Create()
    try{$rng.GetBytes($random)}finally{$rng.Dispose()}
    $secure=ConvertTo-SecureString ([Convert]::ToBase64String($random)+'!aA1') -AsPlainText -Force
    $local=New-LocalUser -Name $user -Password $secure -Description 'Disposable Windows lifecycle gate fixture' -AccountNeverExpires
    $sid=$local.SID.Value
    $users=Get-LocalGroup -SID ([Security.Principal.SecurityIdentifier]::new('S-1-5-32-545'))
    if(-not(Get-LocalGroupMember -Group $users.Name|Where-Object {$_.SID.Value -eq $sid})){Add-LocalGroupMember -Group $users.Name -Member $local}
    $admins=Get-LocalGroup -SID ([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
    if(Get-LocalGroupMember -Group $admins.Name|Where-Object {$_.SID.Value -eq $sid}){throw 'unexpected elevated account'}
    $cred=[Management.Automation.PSCredential]::new("$env:COMPUTERNAME\$user",$secure);$secure=$null
    & icacls.exe $base /grant "*$($sid):(OI)(CI)M"|Out-Null
    if($LASTEXITCODE -ne 0){throw 'fixture ACL grant failed'}
    $raw=[IO.File]::ReadAllText($source)
    if(([regex]::Matches($raw,[regex]::Escape('$approved = $null'))).Count -ne 1){throw 'unexpected unapproved source gate'}
    [IO.File]::WriteAllText((Join-Path $base 'exact.ps1'),$raw,$utf8)
    $falseRow='@{ ActiveForeground=$false }'
    [IO.File]::WriteAllText((Join-Path $base 'not-ready.ps1'),$raw.Replace('$approved = $null',('$approved = '+$falseRow)),$utf8)
    # Only a test-local syntactically valid row, never fetched. No real pin.
    $row=@'
@{ Version='v0.1.0-preview.999'; ArchiveSha='__SHA__'; ArchiveLength=12; AgentSha='__SHA__'; AgentLength=12; Source='__COMMIT__'; DormantOsUser=$true; ActiveForeground=$true; PackageUrl='https://github.com/hctty27/ai-commander/releases/download/v0.1.0-preview.999/ai-commander-v0.1.0-preview.999-windows-x64-agent.zip'; Relay='https://example.invalid' }
'@
    $row=$row.Replace('__SHA__',('0'*64)).Replace('__COMMIT__',('0'*40))
    [IO.File]::WriteAllText((Join-Path $base 'synthetic.ps1'),$raw.Replace('$approved = $null',('$approved = '+$row)),$utf8)
    $bootRow=$row.Substring(0,$row.Length-2)+"; BootLifecycle="+ '$true'+ "; OsUserBootHelperSha='"+('0'*64)+"' }"
    [IO.File]::WriteAllText((Join-Path $base 'synthetic-boot.ps1'),$raw.Replace('$approved = $null',('$approved = '+$bootRow)),$utf8)
    $body=@'
$ErrorActionPreference='Stop'
$base='__BASE__'
$sid='__SID__'
$id=[Security.Principal.WindowsIdentity]::GetCurrent();$p=[Security.Principal.WindowsPrincipal]::new($id)
if($id.User.Value -cne $sid -or $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -or @($id.Groups|Where-Object {$_.Value -eq 'S-1-5-32-544'}).Count -gt 0){throw 'wrong ordinary account'}
$profile=[Environment]::GetFolderPath('UserProfile')
if((Split-Path -Leaf $profile) -ine $id.Name.Split('\')[-1]){throw 'wrong known ordinary profile'}
$local=Join-Path $profile 'AppData\Local'
foreach($dir in @((Join-Path $profile 'AppData'),$local)){if(-not(Test-Path -LiteralPath $dir)){New-Item -ItemType Directory -Path $dir|Out-Null}}
if([Environment]::GetFolderPath('LocalApplicationData') -ine $local){throw 'wrong ordinary LocalAppData'}
$prefix=Join-Path $local 'ai-commander'
$global:PromptCount=0;$global:AllowPrompt=$false
function Read-Host{
    param([string]$Prompt,[switch]$AsSecureString)
    $global:PromptCount++
    if(-not $global:AllowPrompt -or $AsSecureString -or $Prompt -cnotin @('Type INSTALL to authorize this local scope and foreground session','Type INSTALL to authorize this local scope and automatic startup')){throw 'unexpected local/UAC/password prompt'}
    return 'CANCEL'
}
function Invoke-WebRequest{throw 'unexpected download in lifecycle gate fixture'}
function Start-Process{throw 'unexpected task/process launch in lifecycle gate fixture'}
function Assert-Refusal([string]$leaf,[bool]$foreground,[string]$expected){
    $failure=$null
    try{& (Join-Path $base $leaf) -ForegroundOnly:$foreground}catch{$failure=$_.Exception.Message}
    if(-not $failure -or -not $failure.Contains($expected)){throw ('unexpected lifecycle gate: '+$failure)}
    Write-Output ('PASS '+$expected)
}
Assert-Refusal exact.ps1 $false 'No independently approved Windows OS-user lifecycle package'
Assert-Refusal exact.ps1 $true 'No independently approved Windows OS-user lifecycle package'
Assert-Refusal synthetic.ps1 $false 'Verified automatic Windows OS-user startup is not available'
Assert-Refusal not-ready.ps1 $true 'no independently verified active OS-user foreground capability'
if($global:PromptCount -ne 0 -or (Test-Path -LiteralPath $prefix)){throw 'unapproved/default gate mutated or prompted'}
$global:AllowPrompt=$true
Assert-Refusal synthetic.ps1 $true 'Cancelled; nothing installed.'
Assert-Refusal synthetic-boot.ps1 $false 'Cancelled; nothing installed.'
$global:AllowPrompt=$false
if($global:PromptCount -ne 2 -or (Test-Path -LiteralPath $prefix)){throw 'explicit foreground consent did not stay one local prompt'}
New-Item -ItemType Directory -Path $prefix|Out-Null
$sentinel=Join-Path $prefix 'legacy-marker.txt'
[IO.File]::WriteAllText($sentinel,'EXISTING SYNTHETIC SCOPED STATE')
try{
    Assert-Refusal synthetic.ps1 $true 'Existing installation retained unchanged'
    if($global:PromptCount -ne 2 -or [IO.File]::ReadAllText($sentinel) -cne 'EXISTING SYNTHETIC SCOPED STATE'){throw 'existing scope mutated or prompted'}
}finally{Remove-Item -LiteralPath $prefix -Recurse -Force -ErrorAction Stop}
Write-Output 'PASS lifecycle gate actual ordinary-account cleanup; no download/pair/runtime/task'
exit 0
'@
    $script=Join-Path $base 'worker.ps1'
    [IO.File]::WriteAllText($script,$body.Replace('__BASE__',$base).Replace('__SID__',$sid),[Text.UTF8Encoding]::new($true))
    foreach($path in @($script,(Join-Path $base 'exact.ps1'),(Join-Path $base 'synthetic.ps1'),(Join-Path $base 'not-ready.ps1'),(Join-Path $base 'synthetic-boot.ps1'))){
        $tokens=$null;$errors=$null
        [Management.Automation.Language.Parser]::ParseFile($path,[ref]$tokens,[ref]$errors)|Out-Null
        if($errors.Count){throw ($errors|Out-String)}
    }
    $stdout=Join-Path $base 'worker.out';$stderr=Join-Path $base 'worker.err'
    $worker=Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Credential $cred -LoadUserProfile -WorkingDirectory $base -ArgumentList @('-NoProfile','-NonInteractive','-File',('"{0}"' -f $script)) -RedirectStandardOutput $stdout -RedirectStandardError $stderr -PassThru
    $null=$worker.Handle
    if(-not $worker.WaitForExit(120000)){throw 'ordinary lifecycle gate fixture timeout'}
    $worker.WaitForExit()
    $lines=@(Get-Content -LiteralPath $stdout);$lines|Write-Output
    Get-Content -LiteralPath $stderr -TotalCount 100
    if($null -eq $worker.ExitCode -or $worker.ExitCode -ne 0 -or $lines -cnotcontains 'PASS lifecycle gate actual ordinary-account cleanup; no download/pair/runtime/task'){throw 'actual lifecycle gates failed'}
}finally{
    if($worker -and -not $worker.HasExited){$worker.Kill();[void]$worker.WaitForExit(10000)}
    if($sid){
        Get-CimInstance Win32_UserProfile -Filter "SID='$sid'"|Remove-CimInstance -ErrorAction Stop
        Remove-LocalUser -SID ([Security.Principal.SecurityIdentifier]::new($sid)) -ErrorAction Stop
        if(Get-LocalUser -SID ([Security.Principal.SecurityIdentifier]::new($sid)) -ErrorAction SilentlyContinue){throw 'synthetic account retained'}
        if(Get-CimInstance Win32_UserProfile -Filter "SID='$sid'"){throw 'synthetic profile retained'}
    }
    if(Test-Path -LiteralPath $base){Remove-Item -LiteralPath $base -Recurse -Force -ErrorAction Stop}
    if(Test-Path -LiteralPath $base){throw 'fixture retained'}
}
