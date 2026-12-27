# Actual isolated Windows other-owner held write proof, no runtime activation.
param([Parameter(Mandatory=$true)][string]$Candidate)
$ErrorActionPreference='Stop'
if(-not $env:GITHUB_ACTIONS -or -not $env:RUNNER_TEMP){throw 'disposable CI runner required'}
$candidate=(Resolve-Path -LiteralPath $Candidate).Path
$nonce=[Guid]::NewGuid().ToString('N')
$base=Join-Path "$env:SystemDrive\" ('aic-os-user-'+$nonce)
$user='aic'+$nonce.Substring(0,12)
$sid=$null;$local=$null;$proc=$null;$failure=$null
function Check([bool]$ok,[string]$label){if(-not $ok){throw $label};Write-Output ('PASS '+$label)}
$utf8=[Text.UTF8Encoding]::new($false)
try{
    New-Item -ItemType Directory -Path $base|Out-Null
    $drive=[IO.DriveInfo]::new($base.Substring(0,3))
    Check ($drive.DriveType -eq 'Fixed' -and $drive.DriveFormat -eq 'NTFS') 'actual fixed NTFS disposable fixture'
    $random=New-Object byte[] 32;$rng=[Security.Cryptography.RandomNumberGenerator]::Create()
    try{$rng.GetBytes($random)}finally{$rng.Dispose()}
    $secure=ConvertTo-SecureString ([Convert]::ToBase64String($random)+'!aA1') -AsPlainText -Force
    $local=New-LocalUser -Name $user -Password $secure -Description 'Disposable Windows OS-account file baseline' -AccountNeverExpires
    $sid=$local.SID.Value
    $users=Get-LocalGroup -SID ([Security.Principal.SecurityIdentifier]::new('S-1-5-32-545'))
    if(-not(Get-LocalGroupMember -Group $users.Name|Where-Object {$_.SID.Value -eq $sid})){Add-LocalGroupMember -Group $users.Name -Member $local}
    $admins=Get-LocalGroup -SID ([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
    Check (-not(Get-LocalGroupMember -Group $admins.Name|Where-Object {$_.SID.Value -eq $sid})) 'fixture ordinary non-admin account'
    $cred=[Management.Automation.PSCredential]::new("$env:COMPUTERNAME\$user",$secure);$secure=$null
    & icacls.exe $base /grant "*$($sid):(OI)(CI)M" | Out-Null
    if($LASTEXITCODE -ne 0){throw 'fixture-only ACL grant failed'}
    foreach($item in @('primary','secondary','home','denied','primary\~')){New-Item -ItemType Directory -Path (Join-Path $base $item)|Out-Null}
    foreach($row in @(@('primary\sentinel.txt','PRIMARY'),@('secondary\sentinel.txt','SECONDARY'),@('home\sentinel.txt','SYNTHETIC HOME'),@('primary\~\sentinel.txt','LITERAL TILDE'),@('primary\move.txt','MOVE SENTINEL'),@('denied\sentinel.txt','DENIED SYNTHETIC SENTINEL'))){[IO.File]::WriteAllText((Join-Path $base $row[0]),$row[1],$utf8)}
    $primary=Join-Path $base 'primary';$secondary=Join-Path $base 'secondary';$denied=Join-Path $base 'denied'
    # Create only disposable junctions, then protect target ACL. The actual
    # ordinary user must be unable to read/write the denied target directly
    # or through either entry, independent of original tool policy.
    foreach($row in @(@('junction',$secondary),@('denied-junction',$denied))){
        $link=Join-Path $primary $row[0]
        & cmd.exe /d /c mklink /J $link $row[1] | Out-Null
        if($LASTEXITCODE -ne 0 -or -not((Get-Item -LiteralPath $link -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'synthetic junction creation failed'}
    }
    & icacls.exe $denied /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' /deny "*$($sid):(OI)(CI)F" | Out-Null
    if($LASTEXITCODE -ne 0){throw 'synthetic other-owner directory ACL isolation failed'}
    $other=Join-Path $secondary 'sentinel.txt'
    $otherBefore=([IO.File]::GetAccessControl($other))
    Check ($otherBefore.GetOwner([Security.Principal.SecurityIdentifier]).Value -cne $sid) 'actual inherited writable synthetic file owned by another account'
    $sections=[Security.AccessControl.AccessControlSections]::Access -bor [Security.AccessControl.AccessControlSections]::Owner -bor [Security.AccessControl.AccessControlSections]::Group
    $otherAcl=$otherBefore.GetSecurityDescriptorSddlForm($sections)
    $otherId=(& fsutil.exe file queryfileid $other|Out-String).Trim()
    Check ($LASTEXITCODE -eq 0 -and $otherId -match '0x[0-9A-Fa-f]+') 'actual other-owner initial file identity'
    $deniedFile=Join-Path $denied 'sentinel.txt'
    $beforeHash=(Get-FileHash -LiteralPath $deniedFile -Algorithm SHA256).Hash
    $beforeAcl=([IO.File]::GetAccessControl($deniedFile)).GetSecurityDescriptorSddlForm(([Security.AccessControl.AccessControlSections]::Access -bor [Security.AccessControl.AccessControlSections]::Owner -bor [Security.AccessControl.AccessControlSections]::Group))
    $exe=Join-Path $base 'native-write-probe.exe'
    Copy-Item -LiteralPath $candidate -Destination $exe
    Check ((Get-FileHash -LiteralPath $candidate -Algorithm SHA256).Hash -ceq (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash) 'exact native write test executable copy'
    $body=@'
$ErrorActionPreference='Stop'
$base='__BASE__'
$sid='__SID__'
$exe=Join-Path $base 'native-write-probe.exe'
$id=[Security.Principal.WindowsIdentity]::GetCurrent()
$p=[Security.Principal.WindowsPrincipal]::new($id)
if($id.User.Value -ne $sid -or $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -or @($id.Groups|Where-Object {$_.Value -eq 'S-1-5-32-544'}).Count){throw 'unexpected standard account token'}
Write-Output 'PASS exact actual standard user token'
$denied=Join-Path $base 'denied\sentinel.txt'
$blocked=$false
try{$stream=[IO.File]::OpenRead($denied);$stream.Dispose()}catch {if($_.Exception -is [UnauthorizedAccessException] -or $_.Exception.InnerException -is [UnauthorizedAccessException]){$blocked=$true}else{throw}}
if(-not $blocked){throw 'fixture direct ordinary filesystem read did not deny'}
$blocked=$false
try{$stream=[IO.File]::Open($denied,[IO.FileMode]::Open,[IO.FileAccess]::Write);$stream.Dispose()}catch {if($_.Exception -is [UnauthorizedAccessException] -or $_.Exception.InnerException -is [UnauthorizedAccessException]){$blocked=$true}else{throw}}
if(-not $blocked){throw 'fixture direct ordinary filesystem write did not deny'}
Write-Output 'PASS actual OS ACL denies standard token read/write independent of candidate'
$env:AIC_OS_USER_WRITE_FIXTURE=$base
& $exe --exact actual_other_owner_write --nocapture
if($LASTEXITCODE -ne 0){throw ('native other-owner test exit: '+$LASTEXITCODE)}
Write-Output 'PASS native full account write baseline completed'
exit 0
'@
    $worker=Join-Path $base 'worker.ps1'
    [IO.File]::WriteAllText($worker,$body.Replace('__BASE__',$base).Replace('__SID__',$sid),[Text.UTF8Encoding]::new($true))
    $tokens=$null;$errors=$null
    [Management.Automation.Language.Parser]::ParseFile($worker,[ref]$tokens,[ref]$errors)|Out-Null
    if($errors.Count){throw ($errors|Out-String)}
    $stdout=Join-Path $base 'worker.out';$stderr=Join-Path $base 'worker.err'
    $proc=Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Credential $cred -LoadUserProfile -WorkingDirectory $base -ArgumentList @('-NoProfile','-NonInteractive','-File',('"{0}"' -f $worker)) -RedirectStandardOutput $stdout -RedirectStandardError $stderr -PassThru
    $null=$proc.Handle
    if(-not $proc.WaitForExit(180000)){throw 'actual ordinary baseline deadline'}
    $proc.WaitForExit()
    Get-Content -LiteralPath $stdout
    if(Test-Path -LiteralPath $stderr){Get-Content -LiteralPath $stderr -TotalCount 100}
    Check ($null -ne $proc.ExitCode -and $proc.ExitCode -eq 0 -and (Get-Content -LiteralPath $stdout) -ccontains 'PASS native full account write baseline completed' -and (Get-Content -LiteralPath $stdout) -ccontains 'PASS actual Windows other-owner held write and rollback proof') 'actual held native write worker successful'
    $otherAfterId=(& fsutil.exe file queryfileid $other|Out-String).Trim()
    Check ($LASTEXITCODE -eq 0 -and $otherAfterId -ceq $otherId -and ([IO.File]::GetAccessControl($other)).GetSecurityDescriptorSddlForm($sections) -ceq $otherAcl -and [IO.File]::ReadAllText($other) -ceq 'OTHER OWNER UPDATED plus') 'native other-owner rewrite/append/rollback exact file identity and owner/group/DACL preserved'
    Check ((Get-FileHash -LiteralPath $deniedFile -Algorithm SHA256).Hash -ceq $beforeHash -and ([IO.File]::GetAccessControl($deniedFile)).GetSecurityDescriptorSddlForm(([Security.AccessControl.AccessControlSections]::Access -bor [Security.AccessControl.AccessControlSections]::Owner -bor [Security.AccessControl.AccessControlSections]::Group)) -ceq $beforeAcl) 'denied synthetic file exact bytes and ACL unchanged'
}catch{$failure=$_.Exception.Message}
finally{
    if($proc -and -not $proc.HasExited){$proc.Kill();[void]$proc.WaitForExit(10000)}
    # Do not recurse across junctions. Remove these two known disposable
    # reparse entries alone before fixture removal.
    foreach($leaf in @('junction','denied-junction')){
        $link=Join-Path (Join-Path $base 'primary') $leaf
        if(Test-Path -LiteralPath $link){& cmd.exe /d /c rmdir $link|Out-Null;if($LASTEXITCODE -ne 0){throw 'junction entry cleanup failed'}}
    }
    if($sid){
        Get-CimInstance Win32_UserProfile -Filter "SID='$sid'"|Remove-CimInstance -ErrorAction Stop
        Remove-LocalUser -SID ([Security.Principal.SecurityIdentifier]::new($sid)) -ErrorAction Stop
        Check (-not(Get-LocalUser -SID ([Security.Principal.SecurityIdentifier]::new($sid)) -ErrorAction SilentlyContinue) -and -not(Get-CimInstance Win32_UserProfile -Filter "SID='$sid'")) 'exact disposable account/profile removed'
    }
    if(Test-Path -LiteralPath $base){Remove-Item -LiteralPath $base -Recurse -Force -ErrorAction Stop}
    Check (-not(Test-Path -LiteralPath $base)) 'synthetic fixture removed'
}
if($failure){throw $failure}
