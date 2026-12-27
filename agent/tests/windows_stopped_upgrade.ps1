param([Parameter(Mandatory=$true)][string]$Agent)
$ErrorActionPreference = 'Stop'
if (-not $env:GITHUB_ACTIONS -or -not $env:RUNNER_TEMP) { throw 'CI runner required' }
$agentPath = (Resolve-Path -LiteralPath $Agent).Path
$nonce = [Guid]::NewGuid().ToString('N')
$fixture = Join-Path "$env:SystemDrive\" ("aic-upgrade-" + $nonce)
$userName = "aic" + $nonce.Substring(0,12)
$local = $null; $sid = $null; $cred = $null; $standard = $null
$primaryFailure = $null
$cleanupFailures = [Collections.Generic.List[string]]::new()
$reported = 0
function Assert([bool]$Condition,[string]$Label) {
    if (-not $Condition) { throw $Label }
    Write-Output "PASS $Label"
}
function Show-Report {
    $reportPath = Join-Path $fixture 'standard-report.txt'
    if (Test-Path -LiteralPath $reportPath) {
        $lines = @(Get-Content -LiteralPath $reportPath -ErrorAction SilentlyContinue)
        if ($lines.Count -gt $script:reported) {
            $lines | Select-Object -Skip $script:reported | ForEach-Object { Write-Output $_ }
            $script:reported = $lines.Count
        }
    }
}
function Native([string]$Executable,[string[]]$Arguments) {
    $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    try { $output = & $Executable @Arguments 2>&1 | Out-String; return @{Code=$LASTEXITCODE;Text=$output} }
    finally { $ErrorActionPreference = $old }
}
try {
    $help = Native $agentPath @('--help')
    Assert ($help.Code -eq 0 -and $help.Text.Contains('Windows x64 local installation') -and $help.Text.Contains('agent.exe upgrade') -and $help.Text.Contains('installed-agent.exe remote') -and $help.Text.Contains('separate artifact') -and $help.Text.Contains('print Windows interactive task XML only')) 'Windows local installer help truthfully exposes staged feature scope'
    New-Item -ItemType Directory -Path $fixture | Out-Null
    $elevated = Native $agentPath @('install','--prefix',(Join-Path $fixture 'Elevated'))
    Assert ($elevated.Code -ne 0 -and $elevated.Text.Contains('dedicated non-admin') -and -not (Test-Path -LiteralPath (Join-Path $fixture 'Elevated'))) 'elevated installer refuses before any state mutation'
    $random = New-Object byte[] 32
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($random) } finally { $rng.Dispose() }
    $password = [Convert]::ToBase64String($random) + '!aA1'
    $secure = ConvertTo-SecureString $password -AsPlainText -Force
    $password = $null
    $local = New-LocalUser -Name $userName -Password $secure -Description 'Disposable AI Commander upgrade CI fixture' -AccountNeverExpires
    $sid = $local.SID.Value
    $users = Get-LocalGroup -SID ([Security.Principal.SecurityIdentifier]::new('S-1-5-32-545'))
    if (-not (Get-LocalGroupMember -Group $users.Name | Where-Object {$_.SID.Value -eq $sid})) {
        Add-LocalGroupMember -Group $users.Name -Member $local
    }
    $admins = Get-LocalGroup -SID ([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
    Assert (-not (Get-LocalGroupMember -Group $admins.Name | Where-Object {$_.SID.Value -eq $sid})) 'synthetic installer account is not an administrator group member'
    $cred = [Management.Automation.PSCredential]::new("$env:COMPUTERNAME\$userName", $secure)
    $secure = $null
    $principal = "*$sid"
    & icacls.exe $fixture /grant "$($principal):(OI)(CI)M" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'synthetic fixture ACL grant failed' }
    $source = Join-Path $fixture 'external-agent.exe'
    Copy-Item -LiteralPath $agentPath -Destination $source
    $expected = (Get-FileHash -Algorithm SHA256 -LiteralPath $source).Hash.ToLowerInvariant()
    New-Item -ItemType Directory -Path (Join-Path $fixture 'Allowed') | Out-Null
    $body = @'
$ErrorActionPreference = 'Stop'
$base='__FIXTURE__'
$expectedSid='__SID__'
$oldDigest='__DIGEST__'
$source=Join-Path $base 'external-agent.exe'
$newSource=Join-Path $base 'new-agent.exe'
$allowed=Join-Path $base 'Allowed'
$prefix=Join-Path $base 'Installed'
$binary=Join-Path $prefix 'agent.exe'
$config=Join-Path $prefix 'launch.json'
$state=Join-Path $prefix 'state'
$lock=Join-Path $state 'lock'
$journal=Join-Path $prefix '.upgrade.json'
$report=Join-Path $base 'standard-report.txt'
$failed=$false
function Check([bool]$ok,[string]$label) {
    if (-not $ok) { throw $label }
    Add-Content -LiteralPath $report -Value ("PASS " + $label)
}
function Digest([string]$path) {
    $sha=[Security.Cryptography.SHA256]::Create()
    $stream=[IO.File]::OpenRead($path)
    try { return [BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-','').ToLowerInvariant() }
    finally { $stream.Dispose(); $sha.Dispose() }
}
function Native([string]$exe,[string[]]$argv) {
    $old=$ErrorActionPreference; $ErrorActionPreference='Continue'
    try {
        $out=& $exe @argv 2>&1 | ForEach-Object {
            $line=$_.ToString()
            Add-Content -LiteralPath $report -Value ("AGENT " + ($line -replace '[A-Za-z0-9_-]{40,}','[redacted]'))
            $line
        } | Out-String
        return @{Code=$LASTEXITCODE;Text=$out}
    } finally { $ErrorActionPreference=$old }
}
function Upgrade([string]$artifact,[string]$digest,[string[]]$extra=@()) {
    return Native $artifact (@('upgrade','--prefix',$prefix,'--sha256',$digest)+$extra)
}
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
function State-Fingerprint {
    return (@('credential.json','tool-history.jsonl','preferences.json','lock') | ForEach-Object { Digest (Join-Path $state $_) }) -join ':'
}
try {
    $identity=[Security.Principal.WindowsIdentity]::GetCurrent()
    $principal=[Security.Principal.WindowsPrincipal]::new($identity)
    Check ($identity.User.Value -eq $expectedSid -and -not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) 'actual standard user token for stopped upgrade'
    Check ((Digest $source) -eq $oldDigest) 'independent original synthetic artifact SHA256'
    [IO.File]::Copy($source,$newSource,$false)
    $overlay=[Text.Encoding]::UTF8.GetBytes('AI Commander synthetic native upgrade identity')
    $stream=[IO.File]::Open($newSource,[IO.FileMode]::Append,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try { $stream.Write($overlay,0,$overlay.Length); $stream.Flush($true) } finally { $stream.Dispose() }
    $newDigest=Digest $newSource
    Check ($newDigest -ne $oldDigest) 'second independently hashed executable fixture uses distinct synthetic PE overlay'
    $result=Native $source @('install','--prefix',$prefix,'--sha256',$oldDigest,'--relay','http://127.0.0.1:9/','--root',$allowed,'--name','synthetic-upgrade','--allow-command','echo synthetic')
    Check ($result.Code -eq 0 -and (Digest $binary) -eq $oldDigest) 'actual initial stopped Windows install'
    $oldConfig=[IO.File]::ReadAllBytes($config)
    $oldConfigDigest=Digest $config
    # Seed synthetic non-secret private state with exact existing file ACL.
    $cred='{"relay":"http://127.0.0.1:9/","device_id":"00000000-0000-0000-0000-000000000001","device_token":"'+('x'*43)+'"}'
    New-PrivateFile (Join-Path $state 'credential.json') ([Text.Encoding]::UTF8.GetBytes($cred))
    New-PrivateFile (Join-Path $state 'tool-history.jsonl') ([Text.Encoding]::UTF8.GetBytes('{"timestamp":"2026-01-01T00:00:00Z","tool_name":"ping","arguments":{},"output":{},"success":true,"duration_ms":1}' + [Environment]::NewLine))
    New-PrivateFile (Join-Path $state 'preferences.json') ([Text.Encoding]::UTF8.GetBytes('{"fileReadLineLimit":73,"fileWriteLineLimit":11}'))
    $initialState=State-Fingerprint
    Require-Acl (Join-Path $state 'credential.json') 0x13019f
    Require-Acl (Join-Path $state 'tool-history.jsonl') 0x13019f
    $result=Upgrade $newSource $newDigest @('--from-sha256',('0'*64))
    Check ($result.Code -ne 0 -and $result.Text.Contains('changed since upgrade confirmation') -and -not (Test-Path -LiteralPath $journal) -and (Digest $config) -eq $oldConfigDigest -and (Digest $binary) -eq $oldDigest -and (State-Fingerprint) -eq $initialState) 'stale expected executable digest refuses before journal under lock'
    $result=Upgrade $newSource ('0'*64)
    Check ($result.Code -ne 0 -and $result.Text.Contains('artifact checksum mismatch') -and -not (Test-Path -LiteralPath $journal) -and (Digest $binary) -eq $oldDigest) 'wrong new artifact checksum rejected before any journal or mutation'
    $result=Upgrade $newSource $newDigest @('--allow-write')
    Check ($result.Code -ne 0 -and -not (Test-Path -LiteralPath $journal) -and (Digest $config) -eq $oldConfigDigest) 'upgrade does not permit new authorization flags'
    $result=Upgrade $binary $oldDigest
    Check ($result.Code -ne 0 -and $result.Text.Contains('running installed executable') -and -not (Test-Path -LiteralPath $journal)) 'active installed image upgrade refuses before journal mutation'
    $stateLock=[IO.File]::Open($lock,[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::ReadWrite)
    try {
        $stateLock.Lock(0,1)
        $result=Upgrade $newSource $newDigest
        Check ($result.Code -ne 0 -and -not (Test-Path -LiteralPath $journal) -and (Digest $binary) -eq $oldDigest) 'actual held state lock prevents upgrade before journal'
    } finally { $stateLock.Dispose() }
    $alias=Join-Path $prefix 'agent.alias'
    & cmd.exe /d /c mklink /H $alias $binary | Out-Null
    Check ($LASTEXITCODE -eq 0) 'synthetic binary hardlink created'
    $result=Upgrade $newSource $newDigest
    Check ($result.Code -ne 0 -and -not (Test-Path -LiteralPath $journal) -and (Digest $binary) -eq $oldDigest) 'hardlinked installed binary refused before journal'
    Remove-Item -LiteralPath $alias -Force

    # Actual OS-level interruption at the binary publication boundary,
    # not a fabricated successful operation or hidden production failpoint.
    $block=[IO.File]::Open($binary,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::ReadWrite)
    try {
        $result=Upgrade $newSource $newDigest
        Check ($result.Code -ne 0 -and (Test-Path -LiteralPath $journal) -and (Digest $binary) -eq $oldDigest -and (Digest $config) -eq $oldConfigDigest) 'real no-delete-share interrupted upgrade after journal, before binary replacement'
    } finally { $block.Dispose() }
    $forwardJournal=[IO.File]::ReadAllBytes($journal)
    $forwardReceiptDigest=Digest $journal
    Require-Acl $journal 0x13019f
    $result=Native $source @('uninstall','--prefix',$prefix)
    Check ($result.Code -ne 0 -and $result.Text.Contains('interrupted upgrade') -and (Digest $journal) -eq $forwardReceiptDigest) 'pending actual journal blocks stopped uninstall'
    $result=Upgrade $source $oldDigest
    Check ($result.Code -ne 0 -and $result.Text.Contains('same verified artifact') -and (Digest $journal) -eq $forwardReceiptDigest -and (Digest $binary) -eq $oldDigest) 'retry with different independently hashed artifact refused'
    $result=Upgrade $newSource $newDigest @('--from-sha256',$oldDigest)
    Check ($result.Code -eq 0 -and (Digest $binary) -eq $newDigest -and -not (Test-Path -LiteralPath $journal) -and (State-Fingerprint) -eq $initialState) 'real journal-only interrupted state resumes same verified artifact and retains all state'
    $newConfig=[IO.File]::ReadAllBytes($config)
    $newConfigDigest=Digest $config
    $expectedConfig=[Text.Encoding]::UTF8.GetString($oldConfig).Replace($oldDigest,$newDigest)
    Check ([Text.Encoding]::UTF8.GetString($newConfig) -ceq $expectedConfig) 'upgrade changes only launch checksum and preserves local policy'
    Require-Acl $binary 0x1301bf
    Require-Acl $config 0x13019f
    $result=Upgrade $newSource $newDigest
    Check ($result.Code -eq 0 -and $result.Text.Contains('already at requested checksum') -and -not (Test-Path -LiteralPath $journal) -and (State-Fingerprint) -eq $initialState) 'same verified stopped upgrade is idempotent'

    # Actual OS-level interruption after binary replacement but before
    # configuration replacement. A live config read handle denies deletion.
    $block=[IO.File]::Open($config,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::ReadWrite)
    try {
        $result=Upgrade $source $oldDigest
        Check ($result.Code -ne 0 -and (Test-Path -LiteralPath $journal) -and (Digest $binary) -eq $oldDigest -and (Digest $config) -eq $newConfigDigest) 'real config no-delete-share interrupted upgrade after binary replacement'
    } finally { $block.Dispose() }
    $backwardJournal=[IO.File]::ReadAllBytes($journal)
    Require-Acl $journal 0x13019f
    $backwardReceiptDigest=Digest $journal
    $result=Upgrade $source $oldDigest @('--from-sha256',$newDigest)
    Check ($result.Code -ne 0 -and $result.Text.Contains('changed since upgrade confirmation') -and (Digest $journal) -eq $backwardReceiptDigest -and (State-Fingerprint) -eq $initialState) 'recovery stale expected binary leaves exact receipt and state untouched'
    $result=Upgrade $source $oldDigest @('--from-sha256',$oldDigest)
    Check ($result.Code -eq 0 -and (Digest $binary) -eq $oldDigest -and (Digest $config) -eq $oldConfigDigest -and -not (Test-Path -LiteralPath $journal) -and (State-Fingerprint) -eq $initialState) 'real binary-replaced interrupted state resumes launch replacement and exact journal removal'

    # As in the Linux regression, materialize the last ordered state using
    # actual prior product-generated receipt bytes and completed files.
    New-PrivateFile $journal $backwardJournal
    Require-Acl $journal 0x13019f
    $result=Upgrade $source $oldDigest
    Check ($result.Code -eq 0 -and (Digest $binary) -eq $oldDigest -and (Digest $config) -eq $oldConfigDigest -and -not (Test-Path -LiteralPath $journal) -and (State-Fingerprint) -eq $initialState) 'materialized post-both-replacements receipt resumes only cleanup'

    New-PrivateFile $journal $forwardJournal
    [IO.File]::WriteAllBytes($config,$newConfig)
    $result=Upgrade $newSource $newDigest
    Check ($result.Code -ne 0 -and $result.Text.Contains('unexpected installed checksum') -and (Digest $binary) -eq $oldDigest -and (Test-Path -LiteralPath $journal)) 'out-of-order new config plus old binary is refused, not reconstructed'
    [IO.File]::WriteAllBytes($config,$oldConfig)
    Remove-Item -LiteralPath $journal -Force
    $oldReceipt=[Text.Encoding]::UTF8.GetString($forwardJournal)
    $edited=$oldReceipt.Replace('"allow_write":false','"allow_write":true')
    Check ($edited -cne $oldReceipt) 'synthetic receipt policy substitution fixture'
    New-PrivateFile $journal ([Text.Encoding]::UTF8.GetBytes($edited))
    $result=Upgrade $newSource $newDigest
    Check ($result.Code -ne 0 -and $result.Text.Contains('policy does not match') -and (Digest $config) -eq $oldConfigDigest -and (Digest $binary) -eq $oldDigest -and (Test-Path -LiteralPath $journal)) 'edited receipt policy cannot expand local authorization'
    Remove-Item -LiteralPath $journal -Force

    New-PrivateFile $journal $forwardJournal
    $alias=Join-Path $prefix 'journal.alias'
    & cmd.exe /d /c mklink /H $alias $journal | Out-Null
    Check ($LASTEXITCODE -eq 0) 'synthetic receipt hardlink created'
    $result=Upgrade $newSource $newDigest
    Check ($result.Code -ne 0 -and (Test-Path -LiteralPath $alias) -and (Test-Path -LiteralPath $journal) -and (Digest $binary) -eq $oldDigest) 'hard-linked recovery receipt refused atomically'
    Remove-Item -LiteralPath $alias -Force
    Remove-Item -LiteralPath $journal -Force
    $result=Upgrade $newSource $newDigest
    Check ($result.Code -eq 0 -and (Digest $binary) -eq $newDigest -and (Digest $config) -eq $newConfigDigest -and (State-Fingerprint) -eq $initialState -and -not (Test-Path -LiteralPath $journal)) 'final genuine stopped upgrade preserves complete state'
    $result=Native $source @('uninstall','--prefix',$prefix)
    Check ($result.Code -eq 0 -and -not (Test-Path -LiteralPath $binary) -and (State-Fingerprint) -eq $initialState) 'stopped uninstall after upgrade preserves credential/history/preferences bytes'
    Check (-not (Get-ChildItem -LiteralPath $prefix -Filter '*.tmp' -Force)) 'no stray upgrade temporaries'
} catch {
    Add-Content -LiteralPath $report -Value ("FAIL " + ($_.Exception.Message -replace '[A-Za-z0-9_-]{40,}','[redacted]'))
    $failed=$true
} finally {
    if (Test-Path -LiteralPath $prefix) {
        try { Remove-Item -LiteralPath $prefix -Recurse -Force -ErrorAction Stop }
        catch { Add-Content -LiteralPath $report -Value ('FAIL standard-owner fixture cleanup: ' + ($_.Exception.Message -replace '[A-Za-z0-9_-]{40,}','[redacted]')); $failed=$true }
    }
    if(-not $failed) { Add-Content -LiteralPath $report -Value 'PASS standard-owner upgrade fixture cleanup complete' }
}
if ($failed) { exit 1 }
exit 0
'@
    $body = $body.Replace('__FIXTURE__',$fixture).Replace('__SID__',$sid).Replace('__DIGEST__',$expected)
    $scriptPath = Join-Path $fixture 'standard-test.ps1'
    [IO.File]::WriteAllText($scriptPath,$body,[Text.UTF8Encoding]::new($true))
    $standard = Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Credential $cred -LoadUserProfile -WorkingDirectory $fixture -ArgumentList @('-NoProfile','-NonInteractive','-File',('"{0}"' -f $scriptPath)) -PassThru
    # Keep the actual process handle and do not read the report while its sole writer runs.
    $null=$standard.Handle
    $deadline = [DateTime]::UtcNow.AddSeconds(120)
    while (-not $standard.WaitForExit(3000)) {
        if ([DateTime]::UtcNow -ge $deadline) { throw 'standard-user installer test timed out' }
    }
    Show-Report
    $standard.WaitForExit()
    if ($null -eq $standard.ExitCode -or $standard.ExitCode -ne 0) { throw ('standard-user actual upgrade assertions failed; exit code: ' + $standard.ExitCode) }
    Assert ((Get-Content -LiteralPath (Join-Path $fixture 'standard-report.txt')) -ccontains 'PASS standard-owner upgrade fixture cleanup complete') 'standard worker confirmed successful owner cleanup before exit'
} catch {
    $primaryFailure = $_.Exception.Message -replace '[A-Za-z0-9_-]{40,}','[redacted]'
    Write-Output ("FAIL primary: " + $primaryFailure)
} finally {
    if ($sid) {
        $ownedIds = [Collections.Generic.List[int]]::new()
        Get-CimInstance Win32_Process | ForEach-Object {
            try {
                $owner = Invoke-CimMethod -InputObject $_ -MethodName GetOwnerSid -ErrorAction Stop
                if ($owner.Sid -eq $sid) { $ownedIds.Add([int]$_.ProcessId) }
            } catch {}
        }
        foreach ($ownedPid in $ownedIds) {
            Stop-Process -Id $ownedPid -Force -ErrorAction SilentlyContinue
            try { Wait-Process -Id $ownedPid -Timeout 10 -ErrorAction SilentlyContinue } catch {}
        }
        if ($standard -and -not $standard.HasExited -and -not $standard.WaitForExit(10000)) { $cleanupFailures.Add('standard wrapper still running') }
        if ($standard -and $standard.HasExited) { Show-Report }
        if ((Test-Path -LiteralPath $fixture) -and $cred) {
            try {
                $cleanupScript = Join-Path $fixture 'owner-cleanup.ps1'
                $cleanupBody = @'
$ErrorActionPreference = 'Stop'
$base='__FIXTURE__'
foreach ($owned in @((Join-Path $base 'Installed'),(Join-Path $base 'BadDigest'),(Join-Path $base 'Allowed\Overlap'))) {
    if (Test-Path -LiteralPath $owned) { Remove-Item -LiteralPath $owned -Recurse -Force -ErrorAction Stop }
    if (Test-Path -LiteralPath $owned) { throw 'synthetic private installer fixture retained' }
}
[IO.File]::WriteAllText((Join-Path $base 'owner-cleanup-complete.txt'),'synthetic owner cleanup complete')
exit 0
'@
                [IO.File]::WriteAllText($cleanupScript,$cleanupBody.Replace('__FIXTURE__',$fixture),[Text.UTF8Encoding]::new($true))
                $ownerCleanup = Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Credential $cred -LoadUserProfile -WorkingDirectory $fixture -ArgumentList @('-NoProfile','-NonInteractive','-File',('"{0}"' -f $cleanupScript)) -PassThru
                $null=$ownerCleanup.Handle
                if (-not $ownerCleanup.WaitForExit(30000)) {
                    Stop-Process -Id $ownerCleanup.Id -Force -ErrorAction SilentlyContinue
                    [void]$ownerCleanup.WaitForExit(10000)
                    $cleanupFailures.Add('standard-owner cleanup timed out')
                } else {
                    $ownerCleanup.WaitForExit()
                    $marker=Join-Path $fixture 'owner-cleanup-complete.txt'
                    if ($null -eq $ownerCleanup.ExitCode -or $ownerCleanup.ExitCode -ne 0) { $cleanupFailures.Add('standard-owner cleanup failed; exit code: ' + $ownerCleanup.ExitCode) }
                    elseif (-not (Test-Path -LiteralPath $marker -PathType Leaf) -or [IO.File]::ReadAllText($marker) -cne 'synthetic owner cleanup complete') { $cleanupFailures.Add('standard-owner cleanup completion marker missing') }
                    else { Write-Output 'PASS actual standard owner verified all protected installer state removed' }
                }
            } catch { $cleanupFailures.Add('standard-owner cleanup logon failed') }
        }
        if (Test-Path -LiteralPath $fixture) {
            Remove-Item -LiteralPath $fixture -Recurse -Force -ErrorAction SilentlyContinue
            if (Test-Path -LiteralPath $fixture) {
                & takeown.exe /F $fixture /R /D Y | Out-Null
                & icacls.exe $fixture /grant '*S-1-5-32-544:(OI)(CI)F' /T /C | Out-Null
                for ($i=0; $i -lt 10 -and (Test-Path -LiteralPath $fixture); $i++) {
                    Remove-Item -LiteralPath $fixture -Recurse -Force -ErrorAction SilentlyContinue
                    Start-Sleep -Milliseconds 300
                }
            }
        }
        Get-CimInstance Win32_UserProfile -Filter "SID='$sid'" | Remove-CimInstance -ErrorAction SilentlyContinue
        Remove-LocalUser -SID ([Security.Principal.SecurityIdentifier]::new($sid)) -ErrorAction SilentlyContinue
        if (Get-LocalUser -SID ([Security.Principal.SecurityIdentifier]::new($sid)) -ErrorAction SilentlyContinue) { $cleanupFailures.Add('synthetic account retained') }
        else { Write-Output 'PASS disposable synthetic account removed' }
        if (Get-CimInstance Win32_UserProfile -Filter "SID='$sid'") { $cleanupFailures.Add('synthetic profile retained') }
        else { Write-Output 'PASS disposable synthetic profile removed' }
    } elseif (Test-Path -LiteralPath $fixture) {
        Remove-Item -LiteralPath $fixture -Recurse -Force -ErrorAction SilentlyContinue
    }
    if (Test-Path -LiteralPath $fixture) { $cleanupFailures.Add('synthetic installer directory retained') }
    else { Write-Output 'PASS all synthetic installer files removed' }
    foreach ($failure in $cleanupFailures) { Write-Output ("FAIL cleanup: " + $failure) }
}
if ($primaryFailure -or $cleanupFailures.Count -gt 0) { throw 'native installer fixture unsuccessful; see stage evidence' }
