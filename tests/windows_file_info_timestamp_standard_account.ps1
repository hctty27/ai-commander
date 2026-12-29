param([Parameter(Mandatory=$true)][string]$Reference,[Parameter(Mandatory=$true)][string]$Candidate)
$ErrorActionPreference='Stop'
if(-not $env:GITHUB_ACTIONS -or -not $env:RUNNER_TEMP){throw 'fresh CI runner required'}
$referencePath=(Resolve-Path -LiteralPath $Reference).Path
$candidatePath=(Resolve-Path -LiteralPath $Candidate).Path
$referenceHash=(Get-FileHash -LiteralPath $referencePath -Algorithm SHA256).Hash
$candidateHash=(Get-FileHash -LiteralPath $candidatePath -Algorithm SHA256).Hash
if($referenceHash -eq $candidateHash){throw 'expected distinct compiled binaries'}
$node=(Get-Command node).Source
$repo=(Resolve-Path -LiteralPath 'frozen-upstream').Path
$nonce=[Guid]::NewGuid().ToString('N')
$fixture=Join-Path "$env:SystemDrive\" ('aic-date-'+$nonce)
$userName='aic'+$nonce.Substring(0,12)
$local=$null;$sid=$null;$proc=$null;$failure=$null
try{
    New-Item -ItemType Directory -Path $fixture | Out-Null
    $random=New-Object byte[] 32
    $rng=[Security.Cryptography.RandomNumberGenerator]::Create()
    try{$rng.GetBytes($random)}finally{$rng.Dispose()}
    $password=[Convert]::ToBase64String($random)+'!aA1'
    $secret=ConvertTo-SecureString $password -AsPlainText -Force
    $password=$null
    $local=New-LocalUser -Name $userName -Password $secret -Description 'Disposable AI Commander timestamp CI fixture' -AccountNeverExpires
    $sid=$local.SID.Value
    $users=Get-LocalGroup -SID ([Security.Principal.SecurityIdentifier]::new('S-1-5-32-545'))
    if(-not (Get-LocalGroupMember -Group $users.Name | Where-Object {$_.SID.Value -eq $sid})){Add-LocalGroupMember -Group $users.Name -Member $local}
    $admins=Get-LocalGroup -SID ([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
    if(Get-LocalGroupMember -Group $admins.Name | Where-Object {$_.SID.Value -eq $sid}){throw 'unexpected administrator'}
    $cred=[Management.Automation.PSCredential]::new("$env:COMPUTERNAME\$userName",$secret)
    $secret=$null
    & icacls.exe $fixture /grant "*${sid}:(OI)(CI)M" | Out-Null
    if($LASTEXITCODE -ne 0){throw 'synthetic fixture ACL grant failed'}
    Copy-Item -LiteralPath $referencePath -Destination (Join-Path $fixture 'file_view_reference.exe')
    $candidateCopy=Join-Path $fixture 'file_view_candidate.exe'
    Copy-Item -LiteralPath $candidatePath -Destination $candidateCopy
    if((Get-FileHash -LiteralPath $candidateCopy -Algorithm SHA256).Hash -ne $candidateHash -or (Get-FileHash -LiteralPath (Join-Path $fixture 'file_view_reference.exe') -Algorithm SHA256).Hash -ne $referenceHash){throw 'binary copy hash mismatch'}
    Copy-Item -LiteralPath 'tests/windows_file_info_timestamp_fixtures.ps1' -Destination (Join-Path $fixture 'timestamp-fixtures.ps1')
    Copy-Item -LiteralPath 'tests/windows_file_info_timestamp_reference.mjs' -Destination (Join-Path $fixture 'reference.mjs')
    $argsList=@(('"{0}"' -f (Join-Path $fixture 'reference.mjs')),('"{0}"' -f $repo),('"{0}"' -f $fixture),$sid)
    $proc=Start-Process -FilePath $node -Credential $cred -LoadUserProfile -WorkingDirectory $fixture -ArgumentList $argsList -PassThru
    $null=$proc.Handle
    if(-not $proc.WaitForExit(150000)){throw 'actual standard-account timestamp oracle timeout'}
    if($proc.ExitCode -ne 0){throw 'actual standard-account timestamp oracle failed'}
}catch{$failure=$_.Exception.Message}
finally{
    $report=Join-Path $fixture 'standard-report.txt'
    if(Test-Path -LiteralPath $report){Get-Content -LiteralPath $report}
    if($proc -and -not $proc.HasExited){
        # Node bounds each owned direct child at 30s; never inspect ambient process metadata.
        if(-not $proc.WaitForExit(35000)){ $proc.Kill(); [void]$proc.WaitForExit(10000); $failure='standard oracle timeout; fail closed' }
    }
    if($sid){
        Remove-LocalUser -SID ([Security.Principal.SecurityIdentifier]::new($sid)) -ErrorAction Stop
        if(Get-LocalUser -SID ([Security.Principal.SecurityIdentifier]::new($sid)) -ErrorAction SilentlyContinue){throw 'synthetic account retained'}
        Get-CimInstance Win32_UserProfile -Filter "SID='$sid'" | Remove-CimInstance -ErrorAction Stop
        if(Get-CimInstance Win32_UserProfile -Filter "SID='$sid'"){throw 'synthetic profile retained'}
        Write-Output 'PASS disposable standard account/profile removed'
    }
    if(Test-Path -LiteralPath $fixture){Remove-Item -LiteralPath $fixture -Recurse -Force -ErrorAction Stop}
    if(Test-Path -LiteralPath $fixture){throw 'synthetic fixture retained'}
    Write-Output 'PASS synthetic fixture removed'
}
if($failure){throw $failure}
