# Actual standard-account terminal kernel proof only; no production access.
param([Parameter(Mandatory=$true)][string]$Candidate)
$ErrorActionPreference='Stop'
if(-not $env:GITHUB_ACTIONS -or -not $env:RUNNER_TEMP){throw 'disposable CI runner required'}
$candidate=(Resolve-Path -LiteralPath $Candidate).Path
$nonce=[Guid]::NewGuid().ToString('N')
$base=Join-Path "$env:SystemDrive\" ('aic-os-user-terminal-'+$nonce)
$user='aic'+$nonce.Substring(0,12)
$sid=$null;$proc=$null;$failure=$null
function Check([bool]$ok,[string]$label){if(-not $ok){throw $label};Write-Output ('PASS '+$label)}
try{
 New-Item -ItemType Directory -Path $base|Out-Null
 $random=New-Object byte[] 32;$rng=[Security.Cryptography.RandomNumberGenerator]::Create()
 try{$rng.GetBytes($random)}finally{$rng.Dispose()}
 $secure=ConvertTo-SecureString ([Convert]::ToBase64String($random)+'!aA1') -AsPlainText -Force
 $local=New-LocalUser -Name $user -Password $secure -Description 'Disposable Windows OS-account terminal proof' -AccountNeverExpires
 $sid=$local.SID.Value
 $users=Get-LocalGroup -SID ([Security.Principal.SecurityIdentifier]::new('S-1-5-32-545'))
 if(-not(Get-LocalGroupMember -Group $users.Name|Where-Object {$_.SID.Value -eq $sid})){Add-LocalGroupMember -Group $users.Name -Member $local}
 $admins=Get-LocalGroup -SID ([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
 Check (-not(Get-LocalGroupMember -Group $admins.Name|Where-Object {$_.SID.Value -eq $sid})) 'fixture ordinary non-admin account'
 $cred=[Management.Automation.PSCredential]::new("$env:COMPUTERNAME\$user",$secure);$secure=$null
 & icacls.exe $base /grant "*$($sid):(OI)(CI)M" | Out-Null
 if($LASTEXITCODE -ne 0){throw 'fixture-only ACL grant failed'}
 $exe=Join-Path $base 'native-terminal-test.exe'
 Copy-Item -LiteralPath $candidate -Destination $exe
 Check ((Get-FileHash -LiteralPath $candidate -Algorithm SHA256).Hash -ceq (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash) 'exact native test executable copy'
 $body=@'
$ErrorActionPreference='Stop'
$base='__BASE__'
$sid='__SID__'
$exe=Join-Path $base 'native-terminal-test.exe'
$id=[Security.Principal.WindowsIdentity]::GetCurrent()
$p=[Security.Principal.WindowsPrincipal]::new($id)
if($id.User.Value -ne $sid -or $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -or @($id.Groups|Where-Object {$_.Value -eq 'S-1-5-32-544'}).Count){throw 'unexpected standard account token'}
Write-Output 'PASS exact actual standard user token'
& $exe 'process::os_user_admission_tests::actual_os_user_admission_existing_process_lifecycle' --exact --nocapture
if($LASTEXITCODE -ne 0){throw ('native terminal proof exit: '+$LASTEXITCODE)}
Write-Output 'PASS native terminal actual fixture completed'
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
 if(-not $proc.WaitForExit(180000)){throw 'actual ordinary terminal deadline'}
 $proc.WaitForExit()
 Get-Content -LiteralPath $stdout
 if(Test-Path -LiteralPath $stderr){Get-Content -LiteralPath $stderr -TotalCount 100}
 Check ($null -ne $proc.ExitCode -and $proc.ExitCode -eq 0 -and (Get-Content -LiteralPath $stdout) -ccontains 'PASS native terminal actual fixture completed') 'actual isolated terminal worker successful'
 Check ((Get-Content -LiteralPath $stdout) -ccontains "ACTUAL_OS_USER_SUBJECT sid:$sid") 'Rust verified same actual SID'
 Check ((Get-Content -LiteralPath $stdout) -ccontains 'ACTUAL_LEGACY_EXACT_CMDLET_GATE_OK') 'legacy exact authorized Cmdlet and refusal unchanged'
 Check ((Get-Content -LiteralPath $stdout) -ccontains 'ACTUAL_ORDINARY_WRITE_LIST_READ_PIPELINE_OK') 'actual ordinary commands executed'
 Check ((Get-Content -LiteralPath $stdout) -ccontains 'ACTUAL_OWNED_INTERACT_READ_LIST_TERMINATE_OK') 'actual ordinary owned interaction read list kill and force'
 Check ((Get-Content -LiteralPath $stdout) -ccontains 'ACTUAL_REFUSED_AND_MISMATCHED_NO_SPAWN') 'actual refusal controls'
 Check ((Get-Content -LiteralPath $stdout) -ccontains 'ACTUAL_OWNED_SESSION_CLEANUP_OK') 'actual owned session cleanup'
}catch{$failure=$_.Exception.Message}
finally{
 if($proc -and -not $proc.HasExited){$proc.Kill();[void]$proc.WaitForExit(10000)}
 if($sid){
  Get-CimInstance Win32_UserProfile -Filter "SID='$sid'"|Remove-CimInstance -ErrorAction Stop
  Remove-LocalUser -SID ([Security.Principal.SecurityIdentifier]::new($sid)) -ErrorAction Stop
  Check (-not(Get-LocalUser -SID ([Security.Principal.SecurityIdentifier]::new($sid)) -ErrorAction SilentlyContinue) -and -not(Get-CimInstance Win32_UserProfile -Filter "SID='$sid'")) 'exact disposable account/profile removed'
 }
 if(Test-Path -LiteralPath $base){Remove-Item -LiteralPath $base -Recurse -Force -ErrorAction Stop}
 Check (-not(Test-Path -LiteralPath $base)) 'synthetic fixture removed'
}
if($failure){throw $failure}
