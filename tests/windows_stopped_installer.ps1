param([Parameter(Mandatory=$true)][string]$Agent)
$ErrorActionPreference = 'Stop'
if (-not $env:GITHUB_ACTIONS -or -not $env:RUNNER_TEMP) { throw 'CI runner required' }
$agentPath = (Resolve-Path -LiteralPath $Agent).Path
$nonce = [Guid]::NewGuid().ToString('N')
$fixture = Join-Path "$env:SystemDrive\" ("aic-installer-" + $nonce)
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
    $local = New-LocalUser -Name $userName -Password $secure -Description 'Disposable AI Commander installer CI fixture' -AccountNeverExpires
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
$base = '__FIXTURE__'
$expectedSid = '__SID__'
$expected = '__DIGEST__'
$source = Join-Path $base 'external-agent.exe'
$allowed = Join-Path $base 'Allowed'
$prefix = Join-Path $base 'Installed'
$binary = Join-Path $prefix 'agent.exe'
$config = Join-Path $prefix 'launch.json'
$state = Join-Path $prefix 'state'
$lock = Join-Path $state 'lock'
$bad = Join-Path $base 'BadDigest'
$overlap = Join-Path $allowed 'Overlap'
$report = Join-Path $base 'standard-report.txt'
$failed = $false
function Check([bool]$ok,[string]$label) {
    if (-not $ok) { throw $label }
    Add-Content -LiteralPath $report -Value ("PASS " + $label)
}
function Digest([string]$path) {
    $sha = [Security.Cryptography.SHA256]::Create()
    $stream = [IO.File]::OpenRead($path)
    try { return [BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-','').ToLowerInvariant() }
    finally { $stream.Dispose(); $sha.Dispose() }
}
function Native([string]$exe,[string[]]$argv) {
    $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    try {
        $out = & $exe @argv 2>&1 | ForEach-Object {
            $line = $_.ToString()
            Add-Content -LiteralPath $report -Value ("AGENT " + ($line -replace '[A-Za-z0-9_-]{40,}','[redacted]'))
            $line
        } | Out-String
        return @{Code=$LASTEXITCODE;Text=$out}
    } finally { $ErrorActionPreference = $old }
}
function Require-Acl([string]$path,[int]$mask) {
    if ([IO.Directory]::Exists($path)) { $acl = [IO.Directory]::GetAccessControl($path) }
    else { $acl = [IO.File]::GetAccessControl($path) }
    $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    $rules = @($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
    Check ($owner -eq $expectedSid -and $acl.AreAccessRulesProtected -and $rules.Count -eq 1 -and $rules[0].IdentityReference.Value -eq $expectedSid -and $rules[0].AccessControlType -eq 'Allow' -and -not $rules[0].IsInherited -and [int]$rules[0].FileSystemRights -eq $mask) ('exact protected owner-only ACL on ' + [IO.Path]::GetFileName($path))
}
function Install-Args([string]$target,[string]$hash,[string]$name,[bool]$reinstall=$false) {
    $argv = @('install','--prefix',$target,'--sha256',$hash,'--relay','http://127.0.0.1:9/','--root',$allowed,'--name',$name,'--allow-command','echo synthetic')
    if ($reinstall) { $argv += '--reinstall' }
    return $argv
}
try {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    Check ($identity.User.Value -eq $expectedSid -and -not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) 'actual fresh standard account token (no admin)'
    Check ((Digest $source) -eq $expected) 'independent downloaded synthetic artifact SHA256'
    $name = 'synthetic-install'
    $result = Native $source (Install-Args $bad ('0' * 64) $name)
    Check ($result.Code -ne 0 -and $result.Text.Contains('artifact checksum mismatch') -and -not (Test-Path -LiteralPath $bad)) 'wrong artifact digest rejected without creating prefix'
    $result = Native $source (Install-Args $overlap $expected $name)
    Check ($result.Code -ne 0 -and $result.Text.Contains('must not overlap') -and -not (Test-Path -LiteralPath $overlap)) 'installation overlap rejected before create'
    $result = Native $source (Install-Args $prefix $expected $name)
    Check ($result.Code -eq 0 -and $result.Text.Contains('Verified Windows agent installed')) 'genuine local native Windows installation succeeded'
    Check ((Digest $binary) -eq $expected) 'installed executable exact verified SHA256'
    $configDigest = Digest $config
    Require-Acl $prefix 0x1f01ff
    Require-Acl $binary 0x1301bf
    Require-Acl $config 0x13019f
    Require-Acl $state 0x1f01ff
    Require-Acl $lock 0x13019f
    Check (-not (Test-Path -LiteralPath (Join-Path $state 'credential.json'))) 'installation did not pair or start a device'
    $result = Native $source (Install-Args $prefix $expected $name)
    Check ($result.Code -ne 0 -and (Digest $binary) -eq $expected -and (Digest $config) -eq $configDigest) 'new install refuses existing prefix and preserves files'
    $result = Native $source (Install-Args $prefix $expected $name $true)
    Check ($result.Code -ne 0 -and $result.Text.Contains('previously removed executable')) 'reinstall refuses existing executable'
    $result = Native $binary @('uninstall','--prefix',$prefix)
    Check ($result.Code -ne 0 -and (Digest $binary) -eq $expected -and (Digest $config) -eq $configDigest) 'running installed image cannot uninstall itself'
    $stateLock = [IO.File]::Open($lock,[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::ReadWrite)
    try {
        $stateLock.Lock(0,1)
        $result = Native $source @('uninstall','--prefix',$prefix)
        Check ($result.Code -ne 0 -and (Digest $binary) -eq $expected) 'real held state lock prevents uninstall'
    } finally { $stateLock.Dispose() }
    $journal = Join-Path $prefix '.upgrade.json'
    [IO.File]::WriteAllText($journal,'synthetic pending receipt')
    $result = Native $source @('uninstall','--prefix',$prefix)
    Check ($result.Code -ne 0 -and $result.Text.Contains('interrupted upgrade') -and (Digest $binary) -eq $expected) 'pending upgrade receipt prevents uninstall without mutating binary'
    Remove-Item -LiteralPath $journal -Force
    $alias = Join-Path $prefix 'agent.alias'
    & cmd.exe /d /c mklink /H $alias $binary | Out-Null
    Check ($LASTEXITCODE -eq 0) 'created only synthetic same-volume hardlink alias'
    $result = Native $source @('uninstall','--prefix',$prefix)
    Check ($result.Code -ne 0 -and (Digest $binary) -eq $expected -and (Digest $alias) -eq $expected) 'hardlinked executable refused without deleting either name'
    Remove-Item -LiteralPath $alias -Force
    [IO.File]::WriteAllText($binary,'synthetic tampered executable')
    $result = Native $source @('uninstall','--prefix',$prefix)
    Check ($result.Code -ne 0 -and $result.Text.Contains('checksum mismatch') -and [IO.File]::ReadAllText($binary) -eq 'synthetic tampered executable') 'tampered artifact refused without deletion'
    # Restore only this generated synthetic test file, not user data.
    [IO.File]::WriteAllBytes($binary,[IO.File]::ReadAllBytes($source))
    Check ((Digest $binary) -eq $expected) 'synthetic artifact restored for valid lifecycle'
    $result = Native $source @('uninstall','--prefix',$prefix)
    Check ($result.Code -eq 0 -and $result.Text.Contains('executable removed') -and -not (Test-Path -LiteralPath $binary)) 'stopped external native uninstall removes verified executable only'
    Check ((Digest $config) -eq $configDigest -and (Test-Path -LiteralPath $state) -and (Test-Path -LiteralPath $lock)) 'uninstall retained launch configuration and private state'
    $result = Native $source @('uninstall','--prefix',$prefix)
    Check ($result.Code -eq 0 -and $result.Text.Contains('already absent')) 'repeat stopped uninstall is idempotent'
    $result = Native $source (Install-Args $prefix $expected 'different-local-policy' $true)
    Check ($result.Code -ne 0 -and $result.Text.Contains('same verified artifact and local authorization') -and -not (Test-Path -LiteralPath $binary)) 'changed local policy refused by reinstall'
    $result = Native $source (Install-Args $prefix $expected $name $true)
    Check ($result.Code -eq 0 -and (Digest $binary) -eq $expected -and (Digest $config) -eq $configDigest) 'same verified stopped artifact reinstalled preserving configuration'
    Require-Acl $binary 0x1301bf
    $result = Native $source @('uninstall','--prefix',$prefix)
    Check ($result.Code -eq 0 -and -not (Test-Path -LiteralPath $binary)) 'reinstalled artifact removed through verified stopped lifecycle'
    Check (-not (Get-ChildItem -LiteralPath $prefix -Filter '*.tmp' -Force)) 'no stray installation temporaries'
} catch {
    Add-Content -LiteralPath $report -Value ("FAIL " + ($_.Exception.Message -replace '[A-Za-z0-9_-]{40,}','[redacted]'))
    $failed = $true
} finally {
    foreach ($owned in @($prefix,$bad,$overlap)) {
        if (Test-Path -LiteralPath $owned) {
            try { Remove-Item -LiteralPath $owned -Recurse -Force -ErrorAction Stop }
            catch { Add-Content -LiteralPath $report -Value ('FAIL standard-owner fixture cleanup: ' + ($_.Exception.Message -replace '[A-Za-z0-9_-]{40,}','[redacted]')); $failed=$true }
        }
    }
    if(-not $failed) { Add-Content -LiteralPath $report -Value 'PASS standard-owner installer fixture cleanup complete' }
}
if ($failed) { exit 1 }
exit 0
'@
    $body = $body.Replace('__FIXTURE__',$fixture).Replace('__SID__',$sid).Replace('__DIGEST__',$expected)
    $scriptPath = Join-Path $fixture 'standard-test.ps1'
    [IO.File]::WriteAllText($scriptPath,$body,[Text.UTF8Encoding]::new($true))
    $standard = Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Credential $cred -LoadUserProfile -WorkingDirectory $fixture -ArgumentList @('-NoProfile','-NonInteractive','-File',('"{0}"' -f $scriptPath)) -PassThru
    # Retain the actual cross-credential process handle before a short-lived
    # child exits. Start-Process can otherwise lose the Windows exit status.
    $null=$standard.Handle
    $deadline = [DateTime]::UtcNow.AddSeconds(120)
    # The standard wrapper appends its evidence with Add-Content. Do not
    # open that same report from the parent until its sole writer has exited.
    while (-not $standard.WaitForExit(3000)) {
        if ([DateTime]::UtcNow -ge $deadline) { throw 'standard-user installer test timed out' }
    }
    Show-Report
    $standard.WaitForExit()
    if ($null -eq $standard.ExitCode -or $standard.ExitCode -ne 0) { throw ('standard-user actual installer assertions failed; exit code: ' + $standard.ExitCode) }
    Assert ((Get-Content -LiteralPath (Join-Path $fixture 'standard-report.txt')) -ccontains 'PASS standard-owner installer fixture cleanup complete') 'standard worker confirmed successful owner cleanup before exit'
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
        # On a timeout/failure, retain partial evidence only after the writer
        # has stopped. The report reader must never contend with Add-Content.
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
