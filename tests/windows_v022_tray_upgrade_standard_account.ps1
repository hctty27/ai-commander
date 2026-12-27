param([Parameter(Mandatory=$true)][string]$Agent,[Parameter(Mandatory=$true)][string]$OldAgent,[Parameter(Mandatory=$true)][string]$OldTray,[Parameter(Mandatory=$true)][string]$NewTray)
$ErrorActionPreference='Stop'
if (-not $env:GITHUB_ACTIONS -or -not $env:RUNNER_TEMP) { throw 'CI runner required' }
$nonce=[Guid]::NewGuid().ToString('N')
$fixture=Join-Path "$env:SystemDrive\" ("aic-v3-upgrade-"+$nonce)
$userName="aic"+$nonce.Substring(0,12)
$account=$null; $child=$null; $mockProc=$null
try {
    $bytes=New-Object byte[] 32
    $rng=[Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    $pw=ConvertTo-SecureString ([Convert]::ToBase64String($bytes)+'!aA1') -AsPlainText -Force
    $account=New-LocalUser -Name $userName -Password $pw -AccountNeverExpires -Description 'Disposable AI Commander v3 upgrade proof'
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
    Copy-Item -LiteralPath (Resolve-Path -LiteralPath $OldAgent) -Destination (Join-Path $fixture 'old-agent.exe')
    if ((Get-FileHash -LiteralPath (Join-Path $fixture 'old-agent.exe') -Algorithm SHA256).Hash.ToLowerInvariant() -cne 'a12864c4caba00a299c555576c0da2023d987ed7455acc08cd6359f8d800d866') { throw 'old published artifact mismatch' }
    Copy-Item -LiteralPath (Resolve-Path -LiteralPath $OldTray) -Destination (Join-Path $fixture 'old-tray-public.exe')
    Copy-Item -LiteralPath (Resolve-Path -LiteralPath $NewTray) -Destination (Join-Path $fixture 'new-tray-build.exe')
    if ((Get-FileHash -LiteralPath (Join-Path $fixture 'old-tray-public.exe') -Algorithm SHA256).Hash.ToLowerInvariant() -cne '0172bef1d5448930a3f4b99d01fc71c5b1f639cf8492f9e9959d6d2d3c65507b') { throw 'old published tray mismatch' }
    $mockDir=Join-Path $fixture 'mock'
    New-Item -ItemType Directory -Path $mockDir | Out-Null
    $python=(Get-Command python).Source
    $mockScript=(Resolve-Path -LiteralPath 'tests/windows_v3_upgrade_mock.py').Path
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
$old=Join-Path $lab 'old-agent.exe'
$new=Join-Path $lab 'new-agent.exe'
$alt=Join-Path $lab 'synthetic-new-overlay.exe'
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
try {
    $oldDigest=Digest $old;$newDigest=Digest $new
    Check ($oldDigest -ceq 'a12864c4caba00a299c555576c0da2023d987ed7455acc08cd6359f8d800d866' -and $oldDigest -cne $newDigest) 'exact public v0.2.1 old and independently built new executable'
    $ready=Get-Content -LiteralPath (Join-Path $lab 'mock\ready.json') -Raw | ConvertFrom-Json
    $null=Invoke-Native $old @('install','--prefix',$prefix,'--sha256',$oldDigest,'--relay',$ready.origin,'--root',$root,'--name','good','--access-mode','os-user','--confirm-os-user-access') $true 'Verified dormant OS-user installation'
    $out=Invoke-Native $binary @('remote','--pair-os-user','--prefix',$prefix) $true 'Verified dormant pairing receipt saved.'
    $oldLaunch=[IO.File]::ReadAllBytes($launch);$oldLaunchDigest=Digest $launch
    $saved=Get-Content -LiteralPath $pair -Raw | ConvertFrom-Json
    Check ($saved.device_id -ceq $ready.device_id -and -not $out.Text.Contains($saved.device_token)) 'exact old actual pair no credential output'
    Require-Acl $pair 0x13019f;Require-Acl $binary 0x1301bf;Require-Acl $launch 0x13019f
    $pairFingerprint=Pair-Fingerprint
    # Exact historical v0.2.1 File.Copy/Move promotion; no ACL adjustment.
    $tray=Join-Path $prefix 'agent-tray.exe'
    $temp=Join-Path $prefix '.tray-proof.tmp'
    [IO.File]::Copy((Join-Path $lab 'old-tray-public.exe'),$temp,$false)
    [IO.File]::Move($temp,$tray)
    $oldTrayDigest=Digest $tray
    $oldTrayId=[AicPairFileId]::Of($tray)
    $oldTrayAcl=[IO.File]::GetAccessControl($tray)
    Check ($oldTrayAcl.GetOwner([Security.Principal.SecurityIdentifier]).Value -ceq '__SID__' -and $oldTrayDigest -ceq '0172bef1d5448930a3f4b99d01fc71c5b1f639cf8492f9e9959d6d2d3c65507b') 'actual v0.2.1 wrapper tray copy and owner'
    Add-Content -LiteralPath $report -Value ('Old tray DACL protected='+$oldTrayAcl.AreAccessRulesProtected+' ACE count='+@($oldTrayAcl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])).Count)
    $traySource=Join-Path $root 'new-tray-source.exe'
    [IO.File]::Copy((Join-Path $lab 'new-tray-build.exe'),$traySource,$false)
    $newTrayDigest=Digest $traySource
    $trayJournal=Join-Path $prefix '.tray-upgrade.json'
    function Tray-Upgrade([string]$observed,[string]$target,[bool]$success,[string]$marker=''){
      $null=Invoke-Native $new @('upgrade-tray','--prefix',$prefix,'--tray-source',$traySource,'--sha256',$target,'--from-sha256',$observed) $success $marker
    }
    $runtime=Start-Runtime 'old'
    Tray-Upgrade $oldTrayDigest $newTrayDigest $false
    Check ((Digest $tray) -ceq $oldTrayDigest -and -not(Test-Path -LiteralPath $trayJournal)) 'active old native session refuses tray mutation'
    Upgrade $new $newDigest $oldDigest $false
    Check (-not (Test-Path -LiteralPath $journal) -and (Digest $binary) -ceq $oldDigest -and (Digest $launch) -ceq $oldLaunchDigest) 'actual active old v0.2 runtime lock refuses upgrade before any mutation'
    Preserved 'active runtime refusal preserves exact pair identity bytes ACL mtime'
    Stop-Runtime $runtime 'old';$runtime=$null
    Upgrade $new $newDigest '' $false '--from-sha256'
    Upgrade $new $newDigest ('0'*64) $false 'changed since OS-user upgrade confirmation'
    Upgrade $new ('0'*64) $oldDigest $false 'artifact checksum mismatch'
    Check (-not (Test-Path -LiteralPath $journal) -and (Digest $binary) -ceq $oldDigest -and (Digest $launch) -ceq $oldLaunchDigest) 'missing CAS, stale old digest, wrong new artifact fail before journal'
    $alias=Join-Path $prefix 'pair.alias'
    & cmd.exe /d /c mklink /H $alias $pair |Out-Null
    Check ($LASTEXITCODE -eq 0) 'synthetic pair hardlink created'
    Upgrade $new $newDigest $oldDigest $false
    Check (-not (Test-Path -LiteralPath $journal)) 'hardlinked pair refused before journal'
    Remove-Item -LiteralPath $alias -Force
    $block=[IO.File]::Open($binary,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::ReadWrite)
    try { Upgrade $new $newDigest $oldDigest $false;Check ((Test-Path -LiteralPath $journal) -and (Digest $binary) -ceq $oldDigest -and (Digest $launch) -ceq $oldLaunchDigest) 'real interrupted native journal before image replacement' }
    finally {$block.Dispose()}
    Require-Acl $journal 0x13019f
    $forwardJournal=[IO.File]::ReadAllBytes($journal);$journalDigest=Digest $journal
    Preserved 'journal before image replacement preserves pair identity and bytes'
    $null=Invoke-Native $binary @('remote','--resume-os-user','--prefix',$prefix) $false
    Check ((Digest $journal) -ceq $journalDigest) 'actual old native runtime blocked by pending journal without reconnect'
    Copy-Item -LiteralPath $new -Destination $alt
    $append=[IO.File]::Open($alt,[IO.FileMode]::Append,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try {$ab=[Text.Encoding]::UTF8.GetBytes('synthetic v3 upgrade fixture only');$append.Write($ab,0,$ab.Length);$append.Flush($true)}finally{$append.Dispose()}
    $altDigest=Digest $alt
    Check ($altDigest -cne $newDigest) 'separately hashed synthetic PE overlay for second interruption'
    Upgrade $alt $altDigest $oldDigest $false 'same verified artifact'
    Upgrade $new $newDigest $newDigest $false 'changed since OS-user upgrade confirmation'
    Check ((Digest $journal) -ceq $journalDigest -and (Digest $binary) -ceq $oldDigest) 'wrong recovery target and stale CAS retain exact journal'
    $pairOther=Join-Path $prefix 'pair.original'
    [IO.File]::Move($pair,$pairOther)
    try {
        New-PrivateFile $pair ([IO.File]::ReadAllBytes($pairOther))
        Upgrade $new $newDigest $oldDigest $false 'journal pairing receipt changed'
        Check ((Digest $journal) -ceq $journalDigest -and (Digest $binary) -ceq $oldDigest) 'substituted same-byte pairing file ID refused'
    } finally {if (Test-Path -LiteralPath $pair) {Remove-Item -LiteralPath $pair -Force};[IO.File]::Move($pairOther,$pair)}
    Preserved 'original pairing file restored with exact ID bytes ACL mtime'
    $premature=[Text.Encoding]::UTF8.GetBytes([Text.Encoding]::UTF8.GetString($oldLaunch).Replace($oldDigest,$newDigest))
    [IO.File]::WriteAllBytes($launch,$premature)
    try {
        Upgrade $new $newDigest $oldDigest $false 'unexpected installed checksum'
        Check ((Digest $binary) -ceq $oldDigest -and (Digest $journal) -ceq $journalDigest) 'out-of-order new launch plus old image refused'
    } finally {[IO.File]::WriteAllBytes($launch,$oldLaunch)}
    Upgrade $new $newDigest $oldDigest $true 'Existing local consent and paired credential retained'
    $newLaunch=[IO.File]::ReadAllBytes($launch);$newLaunchDigest=Digest $launch
    Check ((Digest $binary) -ceq $newDigest -and [Text.Encoding]::UTF8.GetString($newLaunch) -ceq [Text.Encoding]::UTF8.GetString($oldLaunch).Replace($oldDigest,$newDigest) -and -not (Test-Path -LiteralPath $journal)) 'actual released v0.2 to new candidate retains exact launch except checksum'
    Preserved 'successful upgrade preserves original pairing identity bytes ACL mtime'
    New-PrivateFile $journal $forwardJournal
    $oldBinaryTime=[IO.File]::GetLastWriteTimeUtc($binary);$oldLaunchTime=[IO.File]::GetLastWriteTimeUtc($launch)
    Upgrade $new $newDigest $newDigest $true
    Check (-not (Test-Path -LiteralPath $journal) -and (Digest $launch) -ceq $newLaunchDigest -and [IO.File]::GetLastWriteTimeUtc($binary) -eq $oldBinaryTime -and [IO.File]::GetLastWriteTimeUtc($launch) -eq $oldLaunchTime) 'post-both-replacements journal recovery performs cleanup only'
    Upgrade $new $newDigest $newDigest $true 'already at requested checksum'
    Preserved 'same requested checksum no-op retains exact pairing receipt'
    $block=[IO.File]::Open($launch,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::ReadWrite)
    try {Upgrade $alt $altDigest $newDigest $false; Check ((Test-Path -LiteralPath $journal) -and (Digest $binary) -ceq $altDigest -and (Digest $launch) -ceq $newLaunchDigest) 'real interrupted upgrade after image before launch replacement'}
    finally {$block.Dispose()}
    $secondJournalDigest=Digest $journal
    Upgrade $alt $altDigest $newDigest $false 'changed since OS-user upgrade confirmation'
    Check ((Digest $journal) -ceq $secondJournalDigest) 'binary-replaced stale observed CAS retains journal'
    Upgrade $alt $altDigest $altDigest $true
    Check ((Digest $binary) -ceq $altDigest -and -not (Test-Path -LiteralPath $journal)) 'binary-replaced interruption recovered against exact current image'
    Preserved 'second interruption and recovery preserve same pair'
    Upgrade $new $newDigest $altDigest $true
    Check ((Digest $launch) -ceq $newLaunchDigest -and (Digest $binary) -ceq $newDigest) 'restored exact intended candidate binary and launch'
    $text=[Text.Encoding]::UTF8.GetString($forwardJournal)
    $j=$text|ConvertFrom-Json
    $edited=$text.Replace([string]$j.pair_fingerprint,('0'*64))
    Check ($edited -cne $text) 'synthetic altered journal fingerprint prepared'
    New-PrivateFile $journal ([Text.Encoding]::UTF8.GetBytes($edited))
    $editedDigest=Digest $journal
    Upgrade $new $newDigest $newDigest $false
    Check ((Digest $journal) -ceq $editedDigest -and (Digest $launch) -ceq $newLaunchDigest -and (Digest $binary) -ceq $newDigest) 'wrong existing journal fail closed without mutation'
    Remove-Item -LiteralPath $journal -Force
    Require-Acl $pair 0x13019f;Require-Acl $binary 0x1301bf;Require-Acl $launch 0x13019f
    Preserved 'final exact original paired receipt and local ACL'
    Tray-Upgrade ('0'*64) $newTrayDigest $false
    Tray-Upgrade $oldTrayDigest ('0'*64) $false
    Check ((Digest $tray) -ceq $oldTrayDigest -and [AicPairFileId]::Of($tray) -ceq $oldTrayId -and -not(Test-Path -LiteralPath $trayJournal)) 'wrong source or old digest fails before tray journal'
    $alias=Join-Path $prefix 'tray.alias'
    & cmd.exe /d /c mklink /H $alias $tray |Out-Null
    Check ($LASTEXITCODE -eq 0) 'synthetic tray hardlink created'
    Tray-Upgrade $oldTrayDigest $newTrayDigest $false
    Check (-not(Test-Path -LiteralPath $trayJournal)) 'hardlinked tray refuses before journal'
    Remove-Item -LiteralPath $alias -Force
    $block=[IO.File]::Open($tray,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::ReadWrite)
    try {
      Tray-Upgrade $oldTrayDigest $newTrayDigest $false
      Check ((Test-Path -LiteralPath $trayJournal) -and (Digest $tray) -ceq $oldTrayDigest) 'real no-delete share prevents tray replacement after journal publication'
    }finally{$block.Dispose()}
    Require-Acl $trayJournal 0x13019f
    $savedTrayJournal=[IO.File]::ReadAllBytes($trayJournal)
    Tray-Upgrade $newTrayDigest $newTrayDigest $false
    Check ((Digest $tray) -ceq $oldTrayDigest) 'stale tray CAS refuses while pending'
    Tray-Upgrade $oldTrayDigest $newTrayDigest $true 'Verified Windows tray artifact'
    Require-Acl $tray 0x1301bf
    Check ((Digest $tray) -ceq $newTrayDigest -and [AicPairFileId]::Of($tray) -cne $oldTrayId -and -not(Test-Path -LiteralPath $trayJournal)) 'actual atomic tray replacement exact new image'
    $newTrayId=[AicPairFileId]::Of($tray);$newTrayTime=[IO.File]::GetLastWriteTimeUtc($tray)
    New-PrivateFile $trayJournal $savedTrayJournal
    $malformed=[Text.Encoding]::UTF8.GetString($savedTrayJournal).Replace($oldTrayDigest,'invalid-old-digest')
    Remove-Item -LiteralPath $trayJournal -Force
    New-PrivateFile $trayJournal ([Text.Encoding]::UTF8.GetBytes($malformed))
    $badJournal=Digest $trayJournal
    Tray-Upgrade $newTrayDigest $newTrayDigest $false
    Check ((Digest $trayJournal) -ceq $badJournal -and [AicPairFileId]::Of($tray) -ceq $newTrayId) 'malformed old tray hash refuses even after target replacement'
    Remove-Item -LiteralPath $trayJournal -Force
    New-PrivateFile $trayJournal $savedTrayJournal
    Tray-Upgrade $newTrayDigest $newTrayDigest $true
    Check ((Digest $tray) -ceq $newTrayDigest -and [AicPairFileId]::Of($tray) -ceq $newTrayId -and [IO.File]::GetLastWriteTimeUtc($tray) -eq $newTrayTime -and -not(Test-Path -LiteralPath $trayJournal)) 'post-swap recovery removes journal only'
    Tray-Upgrade $newTrayDigest $newTrayDigest $true
    Check ([AicPairFileId]::Of($tray) -ceq $newTrayId -and [IO.File]::GetLastWriteTimeUtc($tray) -eq $newTrayTime) 'same tray exact digest no mutation'
    Check ((Digest $launch) -ceq $newLaunchDigest) 'tray swap preserves exact native launch'
    Preserved 'tray swap preserves pair bytes ID ACL mtime'
    $runtime=Start-Runtime 'new'
    Stop-Runtime $runtime 'new';$runtime=$null
    Preserved 'actual upgraded native runtime reconnects same credential and cleans up'
    Check (@([IO.Directory]::GetFileSystemEntries($prefix)).Count -eq 4) 'no journal state or auxiliary files remain'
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
    if ($stats.unexpected -ne 0 -or $stats.start -ne 1 -or $stats.poll -ne 2 -or @($stats.scenarios).Count -ne 2) { throw 'unexpected pairing or native runtime activity' }
    foreach ($i in 0..1) {
        $sc=$stats.scenarios[$i];$name=@('old','new')[$i]
        if ($sc.name -cne $name -or ($sc.frames -join ',') -cne 'hello,challenge,ready,activated,confirm_active,ready_ack' -or $sc.jobs -ne 1 -or -not $sc.owner_disconnect) {throw 'wrong native runtime frame sequence'}
    }
    Write-Output 'PASS actual public-old and upgraded Windows native runtime same exact paired identity; only one pair, two typed generations, owner disconnects, no re-pair'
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
