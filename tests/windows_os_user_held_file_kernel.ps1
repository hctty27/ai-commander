# Actual isolated shared held file kernel. No remote activation.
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
    foreach($item in @('primary','secondary','home','denied','protected','primary\~')){New-Item -ItemType Directory -Path (Join-Path $base $item)|Out-Null}
    foreach($row in @(@('primary\sentinel.txt','PRIMARY'),@('secondary\sentinel.txt','SECONDARY'),@('home\sentinel.txt','SYNTHETIC HOME'),@('primary\~\sentinel.txt','LITERAL TILDE'),@('primary\move.txt','MOVE SENTINEL'),@('denied\sentinel.txt','DENIED SYNTHETIC SENTINEL'),@('protected\secret.txt','PRIVATE CONTROL CONTENT'))){[IO.File]::WriteAllText((Join-Path $base $row[0]),$row[1],$utf8)}
    $primary=Join-Path $base 'primary';$secondary=Join-Path $base 'secondary';$denied=Join-Path $base 'denied'
    # Create only disposable junctions, then protect target ACL. The actual
    # ordinary user must be unable to read/write the denied target directly
    # or through either entry, independent of original tool policy.
    foreach($row in @(@('junction',$secondary),@('denied-junction',$denied),@('protected-junction',(Join-Path $base 'protected')))){
        $link=Join-Path $primary $row[0]
        & cmd.exe /d /c mklink /J $link $row[1] | Out-Null
        if($LASTEXITCODE -ne 0 -or -not((Get-Item -LiteralPath $link -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'synthetic junction creation failed'}
    }
    $protectedFile=Join-Path $base 'protected\secret.txt'
    & cmd.exe /d /c mklink /H (Join-Path $primary 'protected-hardlink.txt') $protectedFile | Out-Null
    if($LASTEXITCODE -ne 0){throw 'protected fixture hardlink failed'}
    & icacls.exe $denied /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' /deny "*$($sid):(OI)(CI)F" | Out-Null
    if($LASTEXITCODE -ne 0){throw 'synthetic other-owner directory ACL isolation failed'}
    $otherOwnerFile=Join-Path $secondary 'sentinel.txt'
    $otherOwnerAcl=([IO.File]::GetAccessControl($otherOwnerFile)).GetSecurityDescriptorSddlForm(([Security.AccessControl.AccessControlSections]::Access -bor [Security.AccessControl.AccessControlSections]::Owner -bor [Security.AccessControl.AccessControlSections]::Group))
    $otherOwnerSid=([IO.File]::GetAccessControl($otherOwnerFile)).GetOwner([Security.Principal.SecurityIdentifier]).Value
    Check ($otherOwnerSid -cne $sid) 'existing writable fixture has different actual owner'
    $otherOwnerId=(& fsutil.exe file queryFileID $otherOwnerFile | Out-String).Trim()
    if($LASTEXITCODE -ne 0 -or -not $otherOwnerId){throw 'existing actual FileID query failed'}
    $deniedFile=Join-Path $denied 'sentinel.txt'
    $beforeHash=(Get-FileHash -LiteralPath $deniedFile -Algorithm SHA256).Hash
    $beforeAcl=([IO.File]::GetAccessControl($deniedFile)).GetSecurityDescriptorSddlForm(([Security.AccessControl.AccessControlSections]::Access -bor [Security.AccessControl.AccessControlSections]::Owner -bor [Security.AccessControl.AccessControlSections]::Group))
    $exe=Join-Path $base 'native-probe.exe'
    Copy-Item -LiteralPath $candidate -Destination $exe
    Check ((Get-FileHash -LiteralPath $candidate -Algorithm SHA256).Hash -ceq (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash) 'exact native probe executable copy'
    $body=@'
$ErrorActionPreference='Stop'
$base='__BASE__'
$sid='__SID__'
$exe=Join-Path $base 'native-probe.exe'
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
$env:GITHUB_ACTIONS='true' # this fixture is already constrained by the actual hosted parent
$env:AIC_HELD_FIXTURE=$base
& $exe 'tools::os_user_file_kernel::tests::actual_os_user_held_file_kernel' --exact --nocapture
if($LASTEXITCODE -ne 0){throw ('held file kernel proof exit: '+$LASTEXITCODE)}
Write-Output 'PASS native full account primitive baseline completed'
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
    Check ($null -ne $proc.ExitCode -and $proc.ExitCode -eq 0 -and (Get-Content -LiteralPath $stdout) -ccontains 'PASS native full account primitive baseline completed') 'actual isolated native path worker successful'
    Check ((Get-Content -LiteralPath $stdout) -ccontains "ACTUAL_OS_USER_FILE_SUBJECT sid:$sid") 'shared file kernel used exact actual ordinary SID'
    foreach($marker in @('ACTUAL_HELD_DISJOINT_HOME_ALIAS_READ_OK','ACTUAL_HELD_BATCH_GUARD_LIMITS_OK','ACTUAL_HELD_ASYNC_SEARCH_GUARD_IGNORE_CLEANUP_OK','ACTUAL_HELD_DISJOINT_WRITE_APPEND_EDIT_UI_ALIAS_OK','ACTUAL_HELD_MKDIR_MOVE_NO_CLOBBER_OK','ACTUAL_HELD_RECURSIVE_FILTER_OS_DENIED_PROTECTED_OK')){Check ((Get-Content -LiteralPath $stdout) -ccontains $marker) $marker}
    Check (((& fsutil.exe file queryFileID $otherOwnerFile | Out-String).Trim()) -ceq $otherOwnerId -and ([IO.File]::GetAccessControl($otherOwnerFile)).GetSecurityDescriptorSddlForm(([Security.AccessControl.AccessControlSections]::Access -bor [Security.AccessControl.AccessControlSections]::Owner -bor [Security.AccessControl.AccessControlSections]::Group)) -ceq $otherOwnerAcl -and [IO.File]::ReadAllText($otherOwnerFile) -ceq 'UPDATED final') 'other-owner existing native rewrite append edit exact FileID owner group DACL and bytes'
    Check ((Get-FileHash -LiteralPath $deniedFile -Algorithm SHA256).Hash -ceq $beforeHash -and ([IO.File]::GetAccessControl($deniedFile)).GetSecurityDescriptorSddlForm(([Security.AccessControl.AccessControlSections]::Access -bor [Security.AccessControl.AccessControlSections]::Owner -bor [Security.AccessControl.AccessControlSections]::Group)) -ceq $beforeAcl) 'denied synthetic file exact bytes and ACL unchanged'
}catch{$failure=$_.Exception.Message}
finally{
    if($proc -and -not $proc.HasExited){$proc.Kill();[void]$proc.WaitForExit(10000)}
    # Do not recurse across junctions. Remove these two known disposable
    # reparse entries alone before fixture removal.
    foreach($leaf in @('junction','denied-junction','protected-junction')){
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
