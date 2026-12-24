param([Parameter(Mandatory=$true)][string]$Agent)
$ErrorActionPreference = 'Stop'
if (-not $env:GITHUB_ACTIONS -or -not $env:RUNNER_TEMP) { throw 'CI runner required' }
$agentPath = (Resolve-Path -LiteralPath $Agent).Path
$nonce = [Guid]::NewGuid().ToString('N')
$fixture = Join-Path "$env:SystemDrive\" ("aic-foreground-" + $nonce)
$mockDir = Join-Path $env:RUNNER_TEMP ("aic-foreground-mock-" + $nonce)
$userName = "aic" + $nonce.Substring(0,12)
$mock = $null; $standard = $null; $local = $null; $sid = $null; $cred = $null
function Assert([bool]$Condition,[string]$Label) {
    if (-not $Condition) { throw $Label }
    Write-Output "PASS $Label"
}
function Native([string]$Executable,[string[]]$Arguments) {
    $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    try { $output = & $Executable @Arguments 2>&1 | Out-String; return @{Code=$LASTEXITCODE;Text=$output} }
    finally { $ErrorActionPreference = $old }
}
try {
    $help = Native $agentPath @('--help')
    Assert ($help.Code -eq 0 -and $help.Text.Contains('Windows x64 foreground device mode')) 'native Windows help is truthful'
    foreach ($command in @('install','upgrade','remote','service','uninstall')) {
        $result = Native $agentPath @($command)
        Assert ($result.Code -ne 0 -and $result.Text.Contains('This subcommand is Linux-only')) "native Windows $command explicitly unsupported"
    }
    if (Get-Command wsl.exe -ErrorAction SilentlyContinue) {
        $wsl = Native 'wsl.exe' @('--list','--quiet')
        Write-Output "OBSERVATION WSL list exited $($wsl.Code); no WSL install/configuration or real relay started"
        Write-Output (($wsl.Text -replace [char]0, '').Trim())
    } else { Write-Output 'OBSERVATION WSL unavailable; no real Linux relay lifecycle claimed' }
    New-Item -ItemType Directory -Path $fixture,$mockDir | Out-Null
    $elevatedState = Join-Path $fixture 'ElevatedState'
    $elevated = Native $agentPath @('http://127.0.0.1:9/', $fixture, 'synthetic-elevated', '--state-dir', $elevatedState)
    Assert ($elevated.Code -ne 0 -and $elevated.Text.Contains('dedicated non-root user') -and -not (Test-Path -LiteralPath $elevatedState)) 'elevated actual agent refuses before state creation'
    # Normal disposable local-account creation; no elevation or token impersonation.
    $random = New-Object byte[] 32
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($random) } finally { $rng.Dispose() }
    $password = [Convert]::ToBase64String($random) + '!aA1'
    $secure = ConvertTo-SecureString $password -AsPlainText -Force
    $password = $null
    $local = New-LocalUser -Name $userName -Password $secure -Description 'Disposable AI Commander CI fixture' -AccountNeverExpires
    $sid = $local.SID.Value
    $users = Get-LocalGroup -SID ([Security.Principal.SecurityIdentifier]::new('S-1-5-32-545'))
    if (-not (Get-LocalGroupMember -Group $users.Name | Where-Object {$_.SID.Value -eq $sid})) {
        Add-LocalGroupMember -Group $users.Name -Member $local
    }
    $admins = Get-LocalGroup -SID ([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
    Assert (-not (Get-LocalGroupMember -Group $admins.Name | Where-Object {$_.SID.Value -eq $sid})) 'disposable account is not an administrator group member'
    $cred = [Management.Automation.PSCredential]::new("$env:COMPUTERNAME\$userName", $secure)
    $secure = $null
    # Only this freshly created fixture receives the standard-account grant.
    $principal = "*$sid"
    & icacls.exe $fixture /grant "$($principal):(OI)(CI)M" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'synthetic fixture ACL grant failed' }
    Copy-Item -LiteralPath $agentPath -Destination (Join-Path $fixture 'agent.exe')
    New-Item -ItemType Directory -Path (Join-Path $fixture 'Allowed') | Out-Null
    [IO.File]::WriteAllText((Join-Path $fixture 'Allowed\fixture.txt'),"SYNTHETIC WINDOWS FOREGROUND")
    [IO.File]::WriteAllText((Join-Path $fixture 'outside.txt'),"OUTSIDE SENTINEL")
    $python = (Get-Command python).Source
    $mockScript = (Resolve-Path -LiteralPath 'tests/windows_foreground_mock_wire.py').Path
    $mock = Start-Process -FilePath $python -ArgumentList @(('"{0}"' -f $mockScript), ('"{0}"' -f $mockDir)) -PassThru -RedirectStandardOutput (Join-Path $mockDir 'server.out') -RedirectStandardError (Join-Path $mockDir 'server.err')
    $readyPath = Join-Path $mockDir 'ready.json'
    for ($i=0; $i -lt 100 -and -not (Test-Path -LiteralPath $readyPath); $i++) {
        if ($mock.HasExited) { throw 'loopback mock failed before ready' }
        Start-Sleep -Milliseconds 200
    }
    $ready = Get-Content -LiteralPath $readyPath -Raw | ConvertFrom-Json
    Copy-Item -LiteralPath $ready.ca -Destination (Join-Path $fixture 'synthetic-ca.pem')
    # Local synthetic script with no secret; use normal local-script policy.
    # Password never appears in commands, environment, logs, or on disk.
    $body = @'
$ErrorActionPreference = 'Stop'
$base = '__FIXTURE__'
$origin = '__ORIGIN__'
$expectedSid = '__SID__'
$agent = Join-Path $base 'agent.exe'
$allowed = Join-Path $base 'Allowed'
$state = Join-Path $base 'PrivateState'
$absent = Join-Path $base 'AbsentState'
$forbidden = Join-Path $allowed 'Forbidden'
$env:AIC_TLS_CA = Join-Path $base 'synthetic-ca.pem'
$report = Join-Path $base 'standard-report.txt'
$failed = $false
function Check([bool]$ok,[string]$label) {
    if (-not $ok) { throw $label }
    Add-Content -LiteralPath $report -Value ("PASS " + $label)
}
function Invoke-Agent([string[]]$argv) {
    $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    try { $out = & $agent @argv 2>&1 | Out-String; return @{Code=$LASTEXITCODE;Text=$out} }
    finally { $ErrorActionPreference = $old }
}
function Require-Private([string]$path) {
    $acl = Get-Acl -LiteralPath $path
    $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    $rules = @($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
    Check ($owner -eq $expectedSid -and $acl.AreAccessRulesProtected -and $rules.Count -eq 1 -and $rules[0].IdentityReference.Value -eq $expectedSid) ('private owner-only protected ACL on ' + [IO.Path]::GetFileName($path))
}
function Verify-Result($r,[bool]$success,[string]$message,[string]$label) {
    $ok = (($r.Code -eq 0) -eq $success) -and $r.Text.Contains($message)
    if (-not $ok) {
        Add-Content -LiteralPath $report -Value ("DIAGNOSTIC " + ($r.Text -replace '[A-Za-z0-9_-]{40,}','[redacted]'))
    }
    Check $ok $label
}
try {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    Check ($identity.User.Value -eq $expectedSid -and -not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) 'actual fresh local standard account token'
    $result = Invoke-Agent @('logout',$origin,$allowed,'--state-dir',$absent)
    Check ($result.Code -ne 0 -and -not (Test-Path -LiteralPath $absent)) 'logout absent state fails without creating state'
    $result = Invoke-Agent @($origin,$allowed,'synthetic-windows-foreground','--state-dir',$forbidden)
    Verify-Result $result $false 'must not overlap' 'actual agent refuses overlapping state/capability before create'
    Check (-not (Test-Path -LiteralPath $forbidden)) 'overlap did not create state'
    $result = Invoke-Agent @($origin,$allowed,'synthetic-windows-foreground','--state-dir',$state)
    Verify-Result $result $true 'Device ready' 'actual standard-user agent paired and stopped via loopback mock TLS wire'
    Check (Test-Path -LiteralPath (Join-Path $state 'credential.json')) 'actual local credential persisted'
    Check (Test-Path -LiteralPath (Join-Path $state 'tool-history.jsonl')) 'actual local history persisted'
    Require-Private $state
    Require-Private (Join-Path $state 'credential.json')
    Require-Private (Join-Path $state 'tool-history.jsonl')
    $result = Invoke-Agent @($origin,$allowed,'synthetic-windows-foreground','--state-dir',$state)
    Verify-Result $result $true 'Device ready' 'actual agent reopened persisted state and reconnected to mock WSS'
    Check (-not $result.Text.Contains('Pairing code:')) 'reconnect did not pair again'
    $result = Invoke-Agent @('logout',$origin,$allowed,'--state-dir',$state)
    Verify-Result $result $false 'remote logout receipt mismatch' 'mismatched mock receipt rejected'
    Check (Test-Path -LiteralPath (Join-Path $state 'credential.json')) 'mismatch retained actual local credential'
    $result = Invoke-Agent @('logout',$origin,$allowed,'--state-dir',$state)
    Verify-Result $result $true 'saved credential removed' 'matching mock receipt deleted actual local credential'
    Check (-not (Test-Path -LiteralPath (Join-Path $state 'credential.json'))) 'credential file absent after confirmed logout'
    Check (Test-Path -LiteralPath (Join-Path $state 'tool-history.jsonl')) 'logout retained actual private history'
    $result = Invoke-Agent @('logout',$origin,$allowed,'--state-dir',$state)
    Verify-Result $result $true 'No saved device credential' 'repeat logout requires no new remote request'
} catch {
    Add-Content -LiteralPath $report -Value ("FAIL " + ($_.Exception.Message -replace '[A-Za-z0-9_-]{40,}','[redacted]'))
    $failed = $true
} finally {
    foreach ($owned in @($state,$absent,$forbidden)) {
        if (Test-Path -LiteralPath $owned) {
            try { Remove-Item -LiteralPath $owned -Recurse -Force -ErrorAction Stop }
            catch { Add-Content -LiteralPath $report -Value 'FAIL standard-user fixture cleanup'; $failed=$true }
        }
    }
}
if ($failed) { exit 1 }
exit 0
'@
    $body = $body.Replace('__FIXTURE__',$fixture).Replace('__ORIGIN__',$ready.origin).Replace('__SID__',$sid)
    # CreateProcessWithLogonW has a small command-line bound. Use a short
    # -File invocation, not an oversized encoded command. No policy bypass.
    $scriptPath = Join-Path $fixture 'standard-test.ps1'
    [IO.File]::WriteAllText($scriptPath,$body,[Text.UTF8Encoding]::new($true))
    $standard = Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Credential $cred -LoadUserProfile -WorkingDirectory $fixture -ArgumentList @('-NoProfile','-NonInteractive','-File',('"{0}"' -f $scriptPath)) -PassThru
    if (-not $standard.WaitForExit(120000)) { throw 'standard-user synthetic agent test timed out' }
    $reportPath = Join-Path $fixture 'standard-report.txt'
    if (Test-Path -LiteralPath $reportPath) { Get-Content -LiteralPath $reportPath }
    if ($standard.ExitCode -ne 0) { throw 'standard-user actual foreground agent assertions failed' }
    $counts = Get-Content -LiteralPath (Join-Path $mockDir 'stats.json') -Raw | ConvertFrom-Json
    Assert ($counts.start -eq 1 -and $counts.poll -eq 1 -and $counts.ws -eq 2 -and $counts.read -eq 2 -and $counts.escape -eq 2 -and $counts.usage -eq 2 -and $counts.shutdown -eq 2 -and $counts.revoke -eq 2 -and $counts.errors -eq 0) 'loopback MOCK TLS wire counts: one pair, two ready/read/escape/history/shutdown, two revoke receipts, no errors'
    Write-Output 'This was a synthetic mock-wire lifecycle, not the real Linux relay or real service registration.'
} finally {
    if ($mock -and -not $mock.HasExited) { Stop-Process -Id $mock.Id -Force -ErrorAction SilentlyContinue }
    if ($sid) {
        # Only processes owned by the exact synthetic local account are stopped.
        Get-CimInstance Win32_Process | ForEach-Object {
            try {
                $owner = Invoke-CimMethod -InputObject $_ -MethodName GetOwnerSid -ErrorAction Stop
                if ($owner.Sid -eq $sid) { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
            } catch {}
        }
        # Normal fixture cleanup is performed by the standard account. Fallback
        # ownership adjustment is confined to this exact synthetic directory.
        if (Test-Path -LiteralPath $fixture) {
            Remove-Item -LiteralPath $fixture -Recurse -Force -ErrorAction SilentlyContinue
            if (Test-Path -LiteralPath $fixture) {
                & takeown.exe /F $fixture /R /D Y | Out-Null
                & icacls.exe $fixture /grant '*S-1-5-32-544:(OI)(CI)F' /T /C | Out-Null
                Remove-Item -LiteralPath $fixture -Recurse -Force -ErrorAction SilentlyContinue
            }
        }
        Get-CimInstance Win32_UserProfile -Filter "SID='$sid'" | Remove-CimInstance -ErrorAction SilentlyContinue
        Remove-LocalUser -SID ([Security.Principal.SecurityIdentifier]::new($sid)) -ErrorAction SilentlyContinue
        if (Get-LocalUser -SID ([Security.Principal.SecurityIdentifier]::new($sid)) -ErrorAction SilentlyContinue) { throw 'synthetic account cleanup failed' }
        if (Get-CimInstance Win32_UserProfile -Filter "SID='$sid'") { throw 'synthetic profile cleanup failed' }
    } elseif (Test-Path -LiteralPath $fixture) {
        Remove-Item -LiteralPath $fixture -Recurse -Force -ErrorAction SilentlyContinue
    }
    if (Test-Path -LiteralPath $mockDir) { Remove-Item -LiteralPath $mockDir -Recurse -Force -ErrorAction SilentlyContinue }
    if ((Test-Path -LiteralPath $fixture) -or (Test-Path -LiteralPath $mockDir)) { throw 'synthetic directory cleanup failed' }
    Write-Output 'PASS disposable synthetic account/profile/files cleaned (if created)'
}
