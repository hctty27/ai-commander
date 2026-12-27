# Native Windows CI, actual published package, no production pairing.
param([string]$Installer = 'scripts/install-remote-windows-preview1-current.ps1',[string]$CasAgent)
$ErrorActionPreference='Stop'
if (-not $env:GITHUB_ACTIONS -or -not $env:RUNNER_TEMP) { throw 'Disposable CI runner required.' }
$installerPath=(Resolve-Path -LiteralPath $Installer).Path
$casPath=$null
if($CasAgent){$casPath=(Resolve-Path -LiteralPath $CasAgent).Path}
$nonce=[Guid]::NewGuid().ToString('N')
$base=Join-Path "$env:SystemDrive\" ("aic-online-$nonce")
$userName="aic"+$nonce.Substring(0,12)
$sid=$null; $standard=$null; $cred=$null; $failure=$null
$parentProfile=[Environment]::GetFolderPath('UserProfile')
if([string]::IsNullOrWhiteSpace($parentProfile) -or -not(Test-Path -LiteralPath $parentProfile -PathType Container)){throw 'actual runner parent profile unavailable'}
$parentProfileEncoded=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($parentProfile))
function Check([bool]$ok,[string]$label) { if(-not $ok){throw $label}; Write-Host "PASS $label" }
try {
    New-Item -ItemType Directory -Path $base | Out-Null
    $copy=Join-Path $base 'installer.ps1'
    Copy-Item -LiteralPath $installerPath -Destination $copy
    if($casPath){Copy-Item -LiteralPath $casPath -Destination (Join-Path $base 'cas-agent.exe')}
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
$parentProfile=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('__PARENT_PROFILE__'))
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
function Require-Acl([string]$path,[int]$mask) {
    if ([IO.Directory]::Exists($path)) { $acl=[IO.Directory]::GetAccessControl($path) }
    else { $acl=[IO.File]::GetAccessControl($path) }
    $owner=$acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    $rules=@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
    Check ($owner -eq $expectedSid -and $acl.AreAccessRulesProtected -and $rules.Count -eq 1 -and $rules[0].IdentityReference.Value -eq $expectedSid -and $rules[0].AccessControlType -eq 'Allow' -and -not $rules[0].IsInherited -and [int]$rules[0].FileSystemRights -eq $mask) ('exact protected owner-only ACL on '+[IO.Path]::GetFileName($path))
}
function New-PrivateFile([string]$path,[byte[]]$bytes) {
    # Actual protected owner-only synthetic fixture creation. No real credential.
    $owner=[Security.Principal.SecurityIdentifier]::new($expectedSid)
    $acl=[Security.AccessControl.FileSecurity]::new()
    $acl.SetOwner($owner)
    $acl.SetAccessRuleProtection($true,$false)
    $rights=[Security.AccessControl.FileSystemRights]0x13019f
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($owner,$rights,[Security.AccessControl.AccessControlType]::Allow))
    $stream=[IO.FileStream]::new($path,[IO.FileMode]::CreateNew,$rights,[IO.FileShare]::Read,4096,[IO.FileOptions]::None,$acl)
    try { $stream.Write($bytes,0,$bytes.Length); $stream.Flush($true) }
    finally { $stream.Dispose() }
}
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
    # Alternate-credential process environment may be inherited or correctly
    # initialized by the host. Bind to the actual standard token's known
    # profile and compare to the independently recorded parent profile.
    $ownProfile=[Environment]::GetFolderPath('UserProfile')
    $accountName=$id.Name.Split('\')[-1]
    Check (-not [string]::IsNullOrWhiteSpace($ownProfile) -and
        (Split-Path -Path $ownProfile -Leaf) -ieq $accountName -and
        $ownProfile -ine $parentProfile -and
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
    $prefix=Join-Path $env:LOCALAPPDATA 'ai-commander'
    $root=Join-Path $env:USERPROFILE 'aic-allowed'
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
    $oldHash='4d1c45ff7bcd1b602fb86aa7b4e88c41bad83d20f63ce01698e89581e4d99b7f'
    Check ($hash -ceq $oldHash) 'installed published preview.1 inner digest exact'
    # Native Windows install persists the GetFinalPathNameByHandleW DOS path
    # with the extended-length prefix, not the caller's original DOS spelling.
    # Preserve exact persisted launch bytes, not an assumed noncanonical value.
    $beforeLaunchBytes=[IO.File]::ReadAllBytes($launch)
    $strictUtf8=[Text.UTF8Encoding]::new($false,$true)
    $beforeLaunchText=$strictUtf8.GetString($beforeLaunchBytes)
    $beforeConfig=$beforeLaunchText | ConvertFrom-Json
    $canonicalRoot='\\?\'+$root
    Add-Content -LiteralPath $report -Value ('ROOT SHAPE initial canonical='+($beforeConfig.root -ieq $canonicalRoot)+' initial raw DOS='+($beforeConfig.root -ieq $root))
    Check ($beforeConfig.root -ieq $canonicalRoot) 'initial native launch authorizes exact canonical fixture root'
    $expectedFields=@('version','relay','root','name','sha256','allow_write','allow_remote_https','commands') | Sort-Object
    $actualFields=@($beforeConfig.PSObject.Properties | ForEach-Object {$_.Name}) | Sort-Object
    Check (($actualFields -join ',') -ceq ($expectedFields -join ',')) 'initial native launch has exactly the expected fields'
    Check ($beforeConfig.version -eq 1 -and $beforeConfig.name -ceq 'synthetic-online-ci' -and $beforeConfig.relay -ceq 'https://ai-commander.hcsi.cc/' -and $beforeConfig.allow_write -is [bool] -and -not $beforeConfig.allow_write -and $beforeConfig.allow_remote_https -is [bool] -and $beforeConfig.allow_remote_https -and $beforeConfig.commands -is [Array] -and @($beforeConfig.commands).Count -eq 0) 'initial native launch name relay and read-only command policy correct'
    Require-Acl $prefix 0x1f01ff
    Require-Acl $agent 0x1301bf
    Require-Acl $launch 0x13019f
    Require-Acl (Join-Path $prefix 'state') 0x1f01ff
    Require-Acl (Join-Path $prefix 'state\lock') 0x13019f
    Check ([regex]::Matches($beforeLaunchText,[regex]::Escape($oldHash)).Count -eq 1 -and $beforeConfig.sha256 -ceq $oldHash) 'old digest occurs exactly once in stored launch metadata'
    $env:AIC_ONLINE_INSTALL_TEST_ANSWER='UNEXPECTED'
    $missing=Join-Path $base 'missing.zip'
    $output=(& $installer -Root $root -Prefix $prefix -Name 'different-name' -PackageFile $missing -InstallOnly 6>&1 | Out-String)
    Check ($output.Contains('already up to date')) 'same verified version returns without download or prompt'
    $source=[IO.File]::ReadAllText($installer)
    $lf=[string][char]10
    $payload='& {'+$lf+$source+$lf+'}'+$lf
    $output=(Invoke-Expression $payload 6>&1 | Out-String)
    Check ($output.Contains('already up to date')) 'direct alias IEX shape returns without prompt or foreground'
    Check ((FileSha256 $agent) -eq $hash -and (FileSha256 $launch) -eq $conf) 'same version artifact and config preserved'
    # Test the exact ordering functions; no mock product decision.
    $i=$source.IndexOf('function CompareNumber(');$j=$source.IndexOf('function ApprovedByHash(')
    Check ($i -ge 0 -and $j -gt $i) 'actual SemVer source located'
    $checks=@(
        'Check ((CompareVersion ''v0.1.0-preview.2'' ''v0.1.0-preview.10'') -lt 0) ''numeric prerelease ordering'''
        'Check ((CompareVersion ''v0.1.0-preview.10'' ''v0.1.0'') -lt 0) ''stable outranks prerelease'''
        'Check ((CompareVersion ''v0.1.0'' ''v0.1.1-preview.1'') -lt 0) ''core version precedes prerelease comparison'''
        'Check ((CompareVersion ''v0.1.0-1'' ''v0.1.0-alpha'') -lt 0) ''numeric before lexical'''
        'Check ((CompareVersion ''v0.1.0-alpha'' ''v0.1.0-alpha.1'') -lt 0) ''shorter prerelease sequence'''
        'Check ((CompareVersion ''v0.1.0+one'' ''v0.1.0+two'') -eq 0) ''build metadata precedence'''
        'ExpectFailure {CompareVersion ''v0.1.0-preview.01'' ''v0.1.0''} ''Invalid numeric prerelease'' ''invalid leading zero rejected'''
    ) -join $lf
    & ([scriptblock]::Create($source.Substring($i,$j-$i)+$checks))
    $unknown=Join-Path $base 'unknown-prefix'
    New-Item -ItemType Directory -Path $unknown | Out-Null
    [IO.File]::WriteAllBytes((Join-Path $unknown 'agent.exe'),[byte[]](1,2,3,4))
    $unknownHash=FileSha256 (Join-Path $unknown 'agent.exe')
    [IO.File]::WriteAllText((Join-Path $unknown 'launch.json'),('{"version":1,"sha256":"'+$unknownHash+'"}'))
    ExpectFailure {& $installer -Root $root -Prefix $unknown -Name 'synthetic' -InstallOnly} 'Unknown or ambiguous' 'unknown artifact refused'
    Check ((FileSha256 (Join-Path $unknown 'agent.exe')) -ceq $unknownHash) 'unknown installation not overwritten'
    $cas=Join-Path $base 'cas-agent.exe'
    if(Test-Path -LiteralPath $cas){
        # Disposable CI creates a synthetic target package from compiled CAS
        # native candidate; never publishes it or contacts production.
        $casHash=FileSha256 $cas
        Check ($casHash -cne $oldHash) 'distinct native CAS target bytes'
        $members=Join-Path $base 'cas-members'
        New-Item -ItemType Directory -Path $members | Out-Null
        Copy-Item -LiteralPath $cas -Destination (Join-Path $members 'agent.exe')
        $utf8=[Text.UTF8Encoding]::new($false)
        $fixtureSource='1111111111111111111111111111111111111111'
        foreach($member in @('windows-boot-task.ps1','windows-device-install.md','LICENSE','PREVIEW-NOTES.md')){
            [IO.File]::WriteAllText((Join-Path $members $member),'SYNTHETIC CI ONLY',$utf8)
        }
        [IO.File]::WriteAllText((Join-Path $members 'BUILD-INFO.txt'),("source_commit=$fixtureSource"+$lf+'windows_unattended_reboot_verified=false'+$lf),$utf8)
        $lines=@()
        foreach($member in @('agent.exe','windows-boot-task.ps1','windows-device-install.md','LICENSE','PREVIEW-NOTES.md','BUILD-INFO.txt')){
            $lines+=((FileSha256 (Join-Path $members $member))+' *'+$member)
        }
        [IO.File]::WriteAllText((Join-Path $members 'SHA256SUMS'),(($lines -join $lf)+$lf),$utf8)
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $casZip=Join-Path $base 'cas.zip'
        [IO.Compression.ZipFile]::CreateFromDirectory($members,$casZip)
        $casZipHash=FileSha256 $casZip
        $casLen=(Get-Item -LiteralPath $cas).Length
        $casZipLen=(Get-Item -LiteralPath $casZip).Length
        # Adjust only test-local script literals. No runtime product override.
        $row="    @{ Version='v0.1.0-preview.1'; Sha='$oldHash'; Cas="+'$false }'
        $newRow="    @{ Version='v0.1.0-preview.2'; Sha='$casHash'; Cas="+'$true }'
        $candidate=$source.Replace($row,($row+$lf+$newRow))
        $candidate=$candidate.Replace('$targetVersion = ''v0.1.0-preview.1''','$targetVersion = ''v0.1.0-preview.2''')
        $candidate=$candidate.Replace(('$targetAgentHash = '''+$oldHash+''''),('$targetAgentHash = '''+$casHash+''''))
        $candidate=$candidate.Replace('$targetAgentLength = 9775616',('$targetAgentLength = '+$casLen))
        $candidate=$candidate.Replace('$packageLength = 4072685',('$packageLength = '+$casZipLen))
        $candidate=$candidate.Replace('$targetSource = ''8cb9acc6be7aabbec2d2e071ab0af112ac02741c''',('$targetSource = '''+$fixtureSource+''''))
        $candidate=$candidate.Replace('c3c5f0aa3d06437360092e0273970fe20fcd4e9b79d46a17c08562e1a781f9f8',$casZipHash)
        Check ($candidate.Contains($newRow) -and $candidate.Contains('$targetVersion = ''v0.1.0-preview.2''') -and $candidate.Contains($casZipHash)) 'synthetic catalog embedded only in temporary test script'
        $future=Join-Path $base 'future.ps1'
        [IO.File]::WriteAllText($future,$candidate,$utf8)
        $state=Join-Path $prefix 'state'
        $credential=Join-Path $state 'credential.json'
        New-PrivateFile $credential ($utf8.GetBytes('{"relay":"https://ai-commander.hcsi.cc/","device_id":"00000000-0000-4000-8000-000000000001","device_token":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}'))
        Require-Acl $credential 0x13019f
        $credentialHash=FileSha256 $credential
        $env:AIC_ONLINE_INSTALL_TEST_ANSWER='CANCEL'
        ExpectFailure {& $future -Root $root -Prefix $prefix -Name 'ignored' -PackageFile $casZip -InstallOnly} 'Cancelled' 'newer version cancellation'
        Check ((FileSha256 $agent) -ceq $oldHash -and (FileSha256 $launch) -ceq $conf -and (FileSha256 $credential) -ceq $credentialHash) 'cancel preserves executable config and synthetic credential'
        $env:AIC_ONLINE_INSTALL_TEST_ANSWER='UPGRADE'
        ExpectFailure {& $future -Root $root -Prefix $prefix -Name 'ignored' -PackageFile $bad -InstallOnly} 'checksum mismatch' 'newer package mismatch rejected'
        Check ((FileSha256 $agent) -ceq $oldHash -and -not(Test-Path (Join-Path $prefix '.upgrade.json'))) 'bad target never creates journal'
        $lock=[IO.File]::Open((Join-Path $state 'lock'),[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::ReadWrite)
        try {
            $lock.Lock(0,1)
            ExpectFailure {& $future -Root $root -Prefix $prefix -Name 'ignored' -PackageFile $casZip -InstallOnly} 'Native upgrade refused' 'active state lock prevents upgrade'
        } finally {$lock.Dispose()}
        Check ((FileSha256 $agent) -ceq $oldHash -and (FileSha256 $launch) -ceq $conf -and (FileSha256 $credential) -ceq $credentialHash -and -not(Test-Path (Join-Path $prefix '.upgrade.json'))) 'active-state refusal preserves all data'
        # Hold read-only share of launch config; permit native reads but refuse
        # final replacement. This causes the actual recoverable journal state.
        $guard=[IO.File]::Open($launch,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
        try {
            ExpectFailure {& $future -Root $root -Prefix $prefix -Name 'ignored' -PackageFile $casZip -InstallOnly} 'Native upgrade refused' 'configuration replacement blocked'
        } finally {$guard.Dispose()}
        Check ((Test-Path (Join-Path $prefix '.upgrade.json')) -and (FileSha256 $agent) -ceq $casHash -and (FileSha256 $launch) -ceq $conf -and (FileSha256 $credential) -ceq $credentialHash) 'interrupted upgrade has target binary old config and journal'
        $env:AIC_ONLINE_INSTALL_TEST_ANSWER='CANCEL'
        ExpectFailure {& $future -Root $root -Prefix $prefix -Name 'ignored' -PackageFile $casZip -InstallOnly} 'Cancelled' 'recovery needs confirmation even when target binary matches'
        Check (Test-Path (Join-Path $prefix '.upgrade.json')) 'cancel recovery retains journal'
        $env:AIC_ONLINE_INSTALL_TEST_ANSWER='RECOVER'
        & $future -Root $root -Prefix $prefix -Name 'ignored' -PackageFile $casZip -InstallOnly
        $configObject=([IO.File]::ReadAllText($launch) | ConvertFrom-Json)
        Check ((FileSha256 $agent) -ceq $casHash -and $configObject.sha256 -ceq $casHash -and (FileSha256 $credential) -ceq $credentialHash -and -not(Test-Path (Join-Path $prefix '.upgrade.json'))) 'exact target recovery completes and credential retained'
        # Compare actual new launch bytes with actual old launch bytes after
        # replacing only the unique, authenticated 64-character artifact digest.
        $expectedLaunchBytes=$strictUtf8.GetBytes($beforeLaunchText.Replace($oldHash,$casHash))
        $afterLaunchBytes=[IO.File]::ReadAllBytes($launch)
        Add-Content -LiteralPath $report -Value ('ROOT SHAPE after matches initial='+($configObject.root -ceq $beforeConfig.root)+' after canonical='+($configObject.root -ieq $canonicalRoot)+' after raw DOS='+($configObject.root -ieq $root))
        Check ([Convert]::ToBase64String($afterLaunchBytes) -ceq [Convert]::ToBase64String($expectedLaunchBytes)) 'every launch byte preserved except verified artifact checksum'
        Check ($configObject.name -ceq $beforeConfig.name -and $configObject.root -ceq $beforeConfig.root -and $configObject.root -ieq $canonicalRoot -and $configObject.relay -ceq $beforeConfig.relay -and $configObject.allow_write -eq $false -and $configObject.allow_remote_https -eq $true -and @($configObject.commands).Count -eq 0) 'local authorization and device name preserved'
        Require-Acl $prefix 0x1f01ff
        Require-Acl $agent 0x1301bf
        Require-Acl $launch 0x13019f
        Require-Acl $state 0x1f01ff
        Require-Acl (Join-Path $state 'lock') 0x13019f
        Require-Acl $credential 0x13019f
        $env:AIC_ONLINE_INSTALL_TEST_ANSWER='UNEXPECTED'
        $output=(& $future -Root $root -Prefix $prefix -Name 'ignored' -PackageFile $missing -InstallOnly 6>&1 | Out-String)
        Check ($output.Contains('already up to date')) 'updated target now idempotent'
        ExpectFailure {& $installer -Root $root -Prefix $prefix -Name 'ignored' -InstallOnly} 'Unknown or ambiguous' 'older real catalog refuses unknown target'
        $older=Join-Path $base 'older.ps1'
        [IO.File]::WriteAllText($older,$source.Replace($row,($row+$lf+$newRow)),$utf8)
        ExpectFailure {& $older -Root $root -Prefix $prefix -Name 'ignored' -InstallOnly} 'downgrade refused' 'recognized newer install never downgraded'
    } else {
        Add-Content -LiteralPath $report -Value 'SKIP synthetic upgrade/recovery: no compiled CAS agent supplied'
    }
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
    [IO.File]::WriteAllText($worker,$body.Replace('__BASE__',$base).Replace('__SID__',$sid).Replace('__PARENT_PROFILE__',$parentProfileEncoded),[Text.UTF8Encoding]::new($true))
    $standard=Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Credential $cred -LoadUserProfile -WorkingDirectory $base -ArgumentList @('-NoProfile','-NonInteractive','-File',('"{0}"' -f $worker)) -PassThru
    $null=$standard.Handle
    if(-not $standard.WaitForExit(360000)){throw 'standard fixture deadline expired'}
    $standard.WaitForExit()
    Get-Content -LiteralPath (Join-Path $base 'report.txt')
    Check ($null -ne $standard.ExitCode -and $standard.ExitCode -eq 0) 'standard account online installer regression'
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
