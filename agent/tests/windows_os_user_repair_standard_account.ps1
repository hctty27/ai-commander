param([Parameter(Mandatory=$true)][string]$Agent)
$ErrorActionPreference='Stop'
if (-not $env:GITHUB_ACTIONS -or -not $env:RUNNER_TEMP) { throw 'CI runner required' }
$nonce=[Guid]::NewGuid().ToString('N')
$fixture=Join-Path "$env:SystemDrive\" ("aic-v3-pair-repair-"+$nonce)
$userName="aic"+$nonce.Substring(0,12)
$account=$null; $child=$null; $mockProc=$null
try {
    $bytes=New-Object byte[] 32
    $rng=[Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    $pw=ConvertTo-SecureString ([Convert]::ToBase64String($bytes)+'!aA1') -AsPlainText -Force
    $account=New-LocalUser -Name $userName -Password $pw -AccountNeverExpires -Description 'Disposable AI Commander v3 pair repair proof'
    $sid=$account.SID.Value
    $users=Get-LocalGroup -SID ([Security.Principal.SecurityIdentifier]::new('S-1-5-32-545'))
    if (-not (Get-LocalGroupMember -Group $users.Name | Where-Object {$_.SID.Value -eq $sid})) { Add-LocalGroupMember -Group $users.Name -Member $account }
    $admins=Get-LocalGroup -SID ([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
    if (Get-LocalGroupMember -Group $admins.Name | Where-Object {$_.SID.Value -eq $sid}) { throw 'unexpected administrator membership' }
    $credential=[Management.Automation.PSCredential]::new("$env:COMPUTERNAME\$userName",$pw)
    $pw=$null
    New-Item -ItemType Directory -Path $fixture | Out-Null
    & icacls.exe $fixture /grant "*$($sid):(OI)(CI)M" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'fixture ACL grant failed' }
    Copy-Item -LiteralPath (Resolve-Path -LiteralPath $Agent) -Destination (Join-Path $fixture 'new-agent.exe')
    $mockDir=Join-Path $fixture 'mock'
    New-Item -ItemType Directory -Path $mockDir | Out-Null
    $python=(Get-Command python).Source
    $mockScript=(Resolve-Path -LiteralPath 'tests/windows_os_user_repair_mock.py').Path
    $mockProc=Start-Process -FilePath $python -ArgumentList @(('"{0}"' -f $mockScript),('"{0}"' -f $mockDir)) -PassThru
    $null=$mockProc.Handle
    $until=[DateTime]::UtcNow.AddSeconds(15)
    while (-not (Test-Path -LiteralPath (Join-Path $mockDir 'ready.json'))) {
        if ($mockProc.HasExited -or [DateTime]::UtcNow -ge $until) { throw 'synthetic relay failed to start' }
        Start-Sleep -Milliseconds 100
    }
    $body=@'
$ErrorActionPreference='Stop'
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
$principal=[Security.Principal.WindowsPrincipal]::new($identity)
if ($identity.User.Value -ne '__SID__' -or $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'not expected standard account' }
$lab='__FIXTURE__'
$new=Join-Path $lab 'new-agent.exe'
$root=Join-Path $lab 'WorkingDirectory'
$prefix=Join-Path $root 'good'
$binary=Join-Path $prefix 'agent.exe'
$launch=Join-Path $prefix 'launch.json'
$pair=Join-Path $prefix 'os-user-pair.json'
$journal=Join-Path $prefix '.upgrade.json'
$report=Join-Path $lab 'report.txt'
$runtime=$null
Add-Content -LiteralPath $report -Value 'PASS actual ordinary SID worker entered'
New-Item -ItemType Directory -Path $root | Out-Null
$sentinel=Join-Path $root 'sentinel.txt'
[IO.File]::WriteAllText($sentinel,'UPGRADE-SENTINEL')
function Check([bool]$ok,[string]$label) { if (-not $ok) { throw $label }; Add-Content -LiteralPath $report -Value ('PASS '+$label) }
function Digest([string]$path) {
    # Actual standard-account proof cannot depend on the runner owner's
    # inherited PSModulePath. Same .NET SHA-256 stream as legacy proof.
    $sha=[Security.Cryptography.SHA256]::Create()
    $stream=[IO.File]::OpenRead($path)
    try { return [BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-','').ToLowerInvariant() }
    finally { $sha.Dispose(); $stream.Dispose() }
}
function Invoke-Native([string]$exe,[string[]]$argv,[bool]$success,[string]$marker='') {
    $out=Join-Path $lab 'call.stdout';$err=Join-Path $lab 'call.stderr'
    $quoted=@($argv | ForEach-Object { '"' + $_ + '"' })
    $p=Start-Process -FilePath $exe -ArgumentList $quoted -RedirectStandardOutput $out -RedirectStandardError $err -PassThru
    $null=$p.Handle
    if (-not $p.WaitForExit(20000)) { $p.Kill();$p.WaitForExit(5000)|Out-Null;throw 'native upgrade command timed out' }
    $p.WaitForExit()
    $text=(Get-Content -LiteralPath $out -Raw)+(Get-Content -LiteralPath $err -Raw)
    if (($p.ExitCode -eq 0) -ne $success -or ($marker -and -not $text.Contains($marker))) { throw ('unexpected native status '+$p.ExitCode+' expected marker '+$marker) }
    if ([IO.File]::ReadAllText($sentinel) -cne 'UPGRADE-SENTINEL') { throw 'sentinel changed' }
    return @{Text=$text}
}
function Upgrade([string]$exe,[string]$target,[string]$observed,[bool]$success,[string]$marker='') {
    $argv=@('upgrade','--prefix',$prefix,'--sha256',$target)
    if ($observed) {$argv+=@('--from-sha256',$observed)}
    $null=Invoke-Native $exe $argv $success $marker
}
function Require-Acl([string]$path,[int]$mask) {
    $acl=[IO.File]::GetAccessControl($path)
    $owner=$acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    $rules=@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
    Check ($owner -eq '__SID__' -and $acl.AreAccessRulesProtected -and $rules.Count -eq 1 -and $rules[0].IdentityReference.Value -eq '__SID__' -and $rules[0].AccessControlType -eq 'Allow' -and -not $rules[0].IsInherited -and [int]$rules[0].FileSystemRights -eq $mask) ('exact private owner ACL '+[IO.Path]::GetFileName($path))
}
function New-PrivateFile([string]$path,[byte[]]$bytes) {
    $owner=[Security.Principal.SecurityIdentifier]::new('__SID__')
    $acl=[Security.AccessControl.FileSecurity]::new()
    $acl.SetOwner($owner); $acl.SetAccessRuleProtection($true,$false)
    $rights=[Security.AccessControl.FileSystemRights]0x13019f
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($owner,$rights,[Security.AccessControl.AccessControlType]::Allow))
    $stream=[IO.FileStream]::new($path,[IO.FileMode]::CreateNew,$rights,[IO.FileShare]::Read,4096,[IO.FileOptions]::None,$acl)
    try { $stream.Write($bytes,0,$bytes.Length); $stream.Flush($true) } finally {$stream.Dispose()}
}
# Start-Process -Credential can inherit the runner administrator's TEMP.
# Compile the test-only NTFS identity helper in an ordinary-owner-created
# disposable directory; never change another user's permissions.
$workerTemp=Join-Path $lab 'worker-temp'
New-Item -ItemType Directory -Path $workerTemp | Out-Null
$tempOwner=[IO.Directory]::GetAccessControl($workerTemp).GetOwner([Security.Principal.SecurityIdentifier]).Value
Check ($tempOwner -ceq '__SID__') 'ordinary worker owns private fixture compiler temp'
$env:TEMP=$workerTemp
$env:TMP=$workerTemp
$env:PSModulePath=Join-Path $PSHOME 'Modules'
Check (Test-Path -LiteralPath $env:PSModulePath -PathType Container) 'worker autoload restricted to actual Windows PowerShell system modules'
Check ([IO.Path]::GetTempPath().TrimEnd('\') -ceq $workerTemp.TrimEnd('\')) 'compiler temp resolves only to disposable worker directory'
Add-Type -TypeDefinition @"
using System;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public static class AicPairFileId {
 [StructLayout(LayoutKind.Sequential)] struct IdInfo { public UInt64 Volume; public UInt64 Lo; public UInt64 Hi; }
 [DllImport("kernel32.dll", SetLastError=true)] static extern bool GetFileInformationByHandleEx(SafeFileHandle h, int cls, out IdInfo info, UInt32 n);
 public static string Of(string p) {
  using (var f = new FileStream(p,FileMode.Open,FileAccess.Read,FileShare.ReadWrite|FileShare.Delete)) {
   IdInfo info; if (!GetFileInformationByHandleEx(f.SafeFileHandle,18,out info,(UInt32)Marshal.SizeOf(typeof(IdInfo)))) throw new IOException("file ID unavailable");
   return info.Volume.ToString("x16")+info.Lo.ToString("x16")+info.Hi.ToString("x16");
  }
 }
}
"@
Add-Content -LiteralPath $report -Value 'PASS native NTFS file identity helper compiled'
function Pair-Fingerprint {
    return ((Digest $pair)+':'+[AicPairFileId]::Of($pair)+':'+[IO.File]::GetAccessControl($pair).Sddl+':'+[IO.File]::GetLastWriteTimeUtc($pair).Ticks)
}
function Preserved([string]$label) {
    Check ((Pair-Fingerprint) -ceq $pairFingerprint -and -not (Test-Path -LiteralPath (Join-Path $prefix 'state')) -and -not (Test-Path -LiteralPath (Join-Path $prefix '.os-user-pair.lock'))) $label
}
function Start-Runtime([string]$which) {
    $stdout=Join-Path $lab ($which+'.stdout');$stderr=Join-Path $lab ($which+'.stderr')
    $p=Start-Process -FilePath $binary -ArgumentList @('remote','--resume-os-user','--prefix',('"{0}"' -f $prefix)) -RedirectStandardOutput $stdout -RedirectStandardError $stderr -PassThru
    $null=$p.Handle
    $deadline=[DateTime]::UtcNow.AddSeconds(20)
    $marker=Join-Path $lab ('mock\'+$which+'-active.marker')
    while (-not (Test-Path -LiteralPath $marker)) {
        if ($p.HasExited -or [DateTime]::UtcNow -ge $deadline) { if (-not $p.HasExited) {$p.Kill()};throw 'native authenticated runtime not ready' }
        Start-Sleep -Milliseconds 100
    }
    return $p
}
function Stop-Runtime($p,[string]$which) {
    [IO.File]::WriteAllText((Join-Path $lab ('mock\'+$which+'-stop.ok')),'owner disconnect')
    if (-not $p.WaitForExit(15000)) { $p.Kill(); throw 'native runtime did not stop by owner disconnect' }
    $p.WaitForExit()
    Check ($p.ExitCode -eq 0) ('actual native '+$which+' generation clean owner stop')
}
function Status([string]$expected) {
    $result=Invoke-Native $binary @('remote','--status-os-user-pair','--prefix',$prefix) $true
    Check ($result.Text.Trim() -ceq ('Verified OS-user pairing status: '+$expected+'.')) ('exact native pairing status '+$expected)
}
function Repair([bool]$ok,[string]$marker='') {
    $null=Invoke-Native $binary @('remote','--repair-os-user-pair','--prefix',$prefix) $ok $marker
}
function Logout([bool]$ok,[string]$marker='') {
    $null=Invoke-Native $binary @('remote','--logout-os-user','--prefix',$prefix) $ok $marker
}
function Stats { Get-Content -LiteralPath (Join-Path $lab 'mock\stats.json') -Raw | ConvertFrom-Json }
function PairId { return (Get-Content -LiteralPath $pair -Raw|ConvertFrom-Json).device_id }
try {
    $digest=Digest $new
    $ready=Get-Content -LiteralPath (Join-Path $lab 'mock\ready.json') -Raw | ConvertFrom-Json
    $null=Invoke-Native $new @('install','--prefix',$prefix,'--sha256',$digest,'--relay',$ready.origin,'--root',$root,'--name','good','--access-mode','os-user','--confirm-os-user-access') $true 'Verified dormant OS-user installation'
    $launchDigest=Digest $launch
    Status 'unpaired'
    Check ((Stats).status -eq 0 -and -not(Test-Path -LiteralPath $pair)) 'absent status no remote or local mutation'
    Repair $true 'Verified OS-user pairing repaired.'
    Check ((PairId) -ceq $ready.first_id) 'native absent repair publishes fresh approved pair'
    Require-Acl $pair 0x13019f
    $pairFingerprint=Pair-Fingerprint
    Status 'paired'
    $runtime=Start-Runtime 'old'
    Status 'paired'
    Logout $false
    Repair $false
    Check ((Stats).self_revoke -eq 0 -and (Stats).start -eq 1) 'actual active runtime allows status but refuses logout and repair before any remote mutation'
    Stop-Runtime $runtime 'old';$runtime=$null
    Repair $false 'Existing device pairing remains valid'
    Preserved 'valid existing pair refuses replacement and leaves exact receipt'
    foreach($fault in @('401','403','503','nonce')){
        [IO.File]::WriteAllText((Join-Path $lab 'mock\status-fault'),$fault)
        $failed=Invoke-Native $binary @('remote','--status-os-user-pair','--prefix',$prefix) $false
        Check (-not $failed.Text.Contains('Verified OS-user pairing status:')) ('unknown status has no typed marker '+$fault)
        Repair $false
        Preserved ('unknown status/repair retain exact pair '+$fault)
        Remove-Item -LiteralPath (Join-Path $lab 'mock\status-fault')
    }
    [IO.File]::WriteAllText((Join-Path $lab ('mock\owner-revoke-'+$ready.first_id)),'owner deliberately revoked')
    Status 'revoked'
    $info=[Diagnostics.ProcessStartInfo]::new()
    $info.FileName=$binary
    $info.Arguments='remote --repair-os-user-pair --prefix "'+$prefix+'" --stop-on-stdin'
    $info.UseShellExecute=$false;$info.CreateNoWindow=$true
    $info.RedirectStandardInput=$true;$info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true
    $cancel=[Diagnostics.Process]::Start($info);$null=$cancel.Handle
    $stdout=$cancel.StandardOutput.ReadToEndAsync();$stderr=$cancel.StandardError.ReadToEndAsync()
    try{
        $deadline=[DateTime]::UtcNow.AddSeconds(12)
        do { Start-Sleep -Milliseconds 100; if($cancel.HasExited){throw 'cancel test ended before pairing start'};try{$count=(Stats).start}catch{$count=0} } while($count -lt 2 -and [DateTime]::UtcNow -lt $deadline)
        Check ($count -eq 2) 'actual native repair requested new owner pairing before cancel'
        $cancel.StandardInput.Write("STOP`n");$cancel.StandardInput.Flush();$cancel.StandardInput.Close()
        Check ($cancel.WaitForExit(15000) -and $cancel.ExitCode -ne 0) 'explicit local STOP cancels native pairing without force kill'
        $result=$stdout.GetAwaiter().GetResult()+$stderr.GetAwaiter().GetResult()
        Check ($result.Contains('Local OS-user pairing cancelled; existing local pairing retained.') -and -not $result.Contains('Verified OS-user pairing repaired.')) 'native cancellation exact terminal marker'
    }finally{if(!$cancel.HasExited){$cancel.StandardInput.Close();$cancel.WaitForExit(5000)|Out-Null};if(!$cancel.HasExited){throw 'synthetic pairing process did not stop'};$cancel.Dispose()}
    Preserved 'cancelled revoked repair leaves exact old credential and permissions'
    Repair $true 'Verified OS-user pairing repaired.'
    Check ((PairId) -ceq $ready.replacement_id -and (Digest $launch) -ceq $launchDigest) 'native authenticated revoked repair replaces only pair with distinct new ID'
    Require-Acl $pair 0x13019f
    $pairFingerprint=Pair-Fingerprint
    Status 'paired'
    [IO.File]::WriteAllText((Join-Path $lab 'mock\logout-fault'),'503')
    Logout $false
    Preserved 'unconfirmed logout leaves exact pairing receipt'
    [IO.File]::WriteAllText((Join-Path $lab 'mock\logout-fault'),'nonce')
    Logout $false
    Preserved 'mismatched nonce logout leaves exact receipt even if relay revoked'
    Remove-Item -LiteralPath (Join-Path $lab 'mock\logout-fault')
    Status 'revoked'
    $oldIdentity=[AicPairFileId]::Of($pair);$oldBytes=Digest $pair;$oldAcl=[IO.File]::GetAccessControl($pair).Sddl;$oldTime=[IO.File]::GetLastWriteTimeUtc($pair)
    Logout $true 'Verified OS-user device revocation and local unpair.'
    $backup=@(Get-ChildItem -LiteralPath $prefix -Force -File|Where-Object {$_.Name -like '.revoked-pair-*.bak'})
    Check ($backup.Count -eq 1 -and -not(Test-Path -LiteralPath $pair)) 'native logout atomically archives the exact single old receipt only'
    $saved=$backup[0].FullName;Require-Acl $saved 0x13019f
    Check ((Digest $saved) -ceq $oldBytes -and [AicPairFileId]::Of($saved) -ceq $oldIdentity -and [IO.File]::GetAccessControl($saved).Sddl -ceq $oldAcl -and [IO.File]::GetLastWriteTimeUtc($saved) -eq $oldTime) 'native logout backup retains exact bytes identity ACL mtime'
    Status 'unpaired'
    Logout $true 'Verified OS-user pairing status: unpaired.'
    Repair $true 'Verified OS-user pairing repaired.'
    Check ((PairId) -ceq $ready.fresh_id -and (Digest $launch) -ceq $launchDigest -and (Digest $saved) -ceq $oldBytes) 'fresh repair after logout preserves local consent and prior revoked backup'
    Require-Acl $pair 0x13019f
    $runtime=Start-Runtime 'new'
    Status 'paired'
    Stop-Runtime $runtime 'new';$runtime=$null
    Check ((Digest $binary) -ceq $digest -and (Digest $launch) -ceq $launchDigest) 'exact image and launch unchanged through all pairing repair and logout'
    Check (@([IO.Directory]::GetFileSystemEntries($prefix)).Count -eq 4) 'only exact image launch pair and private revoked receipt backup retained'
} catch {
    Add-Content -LiteralPath $report -Value ('FAIL worker: '+($_.Exception.Message -replace '[A-Za-z0-9_-]{40,}','[redacted]'))
    throw
} finally {
    if ($runtime -and -not $runtime.HasExited) {$runtime.Kill();$runtime.WaitForExit(5000)|Out-Null}
    if (Test-Path -LiteralPath $prefix) {Remove-Item -LiteralPath $prefix -Recurse -Force}
    Check (-not (Test-Path -LiteralPath $prefix)) 'synthetic protected prefix removed by actual owner'
}
'@
    $body=$body.Replace('__SID__',$sid).Replace('__FIXTURE__',$fixture)
    $parseTokens=$null; $parseErrors=$null
    $null=[System.Management.Automation.Language.Parser]::ParseInput($body,[ref]$parseTokens,[ref]$parseErrors)
    if ($parseErrors.Count -gt 0) {
        foreach ($e in $parseErrors) { Write-Output ('FAIL worker parse line '+$e.Extent.StartLineNumber+': '+$e.ErrorId) }
        throw 'generated standard-account worker parse failed'
    }
    Write-Output 'PASS generated worker syntax parsed before standard-account launch'
    $script=Join-Path $fixture 'proof.ps1'
    [IO.File]::WriteAllText($script,$body,[Text.UTF8Encoding]::new($true))
    $workerOut=Join-Path $fixture 'worker.stdout';$workerErr=Join-Path $fixture 'worker.stderr'
    $child=Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Credential $credential -LoadUserProfile -WorkingDirectory $fixture -ArgumentList @('-NoProfile','-NonInteractive','-File',('"{0}"' -f $script)) -RedirectStandardOutput $workerOut -RedirectStandardError $workerErr -PassThru
    $null=$child.Handle
    if (-not $child.WaitForExit(220000)) { $child.Kill(); throw 'standard-account upgrade proof timed out' }
    $child.WaitForExit()
    if (Test-Path -LiteralPath (Join-Path $fixture 'report.txt')) { Get-Content -LiteralPath (Join-Path $fixture 'report.txt') }
    if ($child.ExitCode -ne 0) {
        foreach ($path in @($workerOut,$workerErr)) {
            if (Test-Path -LiteralPath $path) {
                Get-Content -LiteralPath $path -TotalCount 40 | ForEach-Object {
                    $line=$_.ToString() -replace '[A-Za-z0-9_-]{40,}','[redacted]'
                    Write-Output ('WORKER '+$line.Substring(0,[Math]::Min($line.Length,300)))
                }
            }
        }
        if (Test-Path -LiteralPath (Join-Path $mockDir 'stats.json')) {
            $diag=Get-Content -LiteralPath (Join-Path $mockDir 'stats.json') -Raw | ConvertFrom-Json
            Write-Output ('MOCK counts start='+$diag.start+' poll='+$diag.poll+' unexpected='+$diag.unexpected+' sessions='+@($diag.scenarios).Count)
        }
        throw "standard-account upgrade proof failed: $($child.ExitCode)"
    }
    $stats=Get-Content -LiteralPath (Join-Path $mockDir 'stats.json') -Raw | ConvertFrom-Json
    if ($stats.unexpected -ne 0 -or $stats.start -ne 4 -or @($stats.approved).Count -ne 3 -or $stats.self_revoke -ne 3 -or @($stats.scenarios).Count -ne 2) { throw 'unexpected pairing or native runtime activity' }
    foreach ($i in 0..1) {
        $sc=$stats.scenarios[$i];$name=@('old','new')[$i]
        if ($sc.name -cne $name -or ($sc.frames -join ',') -cne 'hello,challenge,ready,activated,confirm_active,ready_ack' -or $sc.jobs -ne 1 -or -not $sc.owner_disconnect) {throw 'wrong native runtime frame sequence'}
    }
    Write-Output 'PASS exact four owner pairing attempts, one canceled, three approved, typed status/logout and two native runtime generations, no unexpected relay activity'
} finally {
    if ($mockProc -and -not $mockProc.HasExited) {$mockProc.Kill();$mockProc.WaitForExit(5000)|Out-Null}
    if ($child -and -not $child.HasExited) {$child.Kill();$child.WaitForExit(5000)|Out-Null}
    if ($account) {
        $sid=$account.SID.Value
        Get-CimInstance Win32_UserProfile -Filter "SID='$sid'" | Remove-CimInstance
        Remove-LocalUser -SID ([Security.Principal.SecurityIdentifier]::new($sid))
        if (Get-LocalUser -SID ([Security.Principal.SecurityIdentifier]::new($sid)) -ErrorAction SilentlyContinue) {throw 'synthetic account retained'}
        if (Get-CimInstance Win32_UserProfile -Filter "SID='$sid'") {throw 'synthetic profile retained'}
    }
    if (Test-Path -LiteralPath $fixture) {Remove-Item -LiteralPath $fixture -Recurse -Force}
}
