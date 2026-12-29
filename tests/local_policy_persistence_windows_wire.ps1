param([Parameter(Mandatory=$true)][string]$Agent,[Parameter(Mandatory=$true)][string]$LibTest,[Parameter(Mandatory=$true)][string]$RuntimeTest)
$ErrorActionPreference = 'Stop'
if (-not $env:GITHUB_ACTIONS -or -not $env:RUNNER_TEMP) { throw 'CI runner required' }
$agentPath = (Resolve-Path -LiteralPath $Agent).Path
$nonce = [Guid]::NewGuid().ToString('N')
$fixture = Join-Path "$env:SystemDrive\" ("aic-foreground-" + $nonce)
$mockDir = Join-Path $env:RUNNER_TEMP ("aic-foreground-mock-" + $nonce)
$userName = "aic" + $nonce.Substring(0,12)
$mock = $null; $standard = $null; $local = $null; $sid = $null; $cred = $null
$primaryFailure = $null
$cleanupFailures = [Collections.Generic.List[string]]::new()
$reported = 0
function Show-Evidence {
    $reportPath = Join-Path $fixture 'standard-report.txt'
    if (Test-Path -LiteralPath $reportPath) {
        $lines = @(Get-Content -LiteralPath $reportPath -ErrorAction SilentlyContinue)
        if ($lines.Count -gt $script:reported) {
            $lines | Select-Object -Skip $script:reported | ForEach-Object { Write-Output $_ }
            $script:reported = $lines.Count
        }
    }
    $statsPath = Join-Path $mockDir 'stats.json'
    if (Test-Path -LiteralPath $statsPath) {
        try { $s = Get-Content -LiteralPath $statsPath -Raw | ConvertFrom-Json; Write-Output ("MOCK COUNTS " + ($s | ConvertTo-Json -Compress)) } catch {}
    }
}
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
    New-Item -ItemType Directory -Path $fixture,$mockDir | Out-Null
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
    foreach ($name in @('bin','first','second','third','outside','native-temp')) {
        New-Item -ItemType Directory -Path (Join-Path $fixture $name) | Out-Null
    }
    Copy-Item -LiteralPath $agentPath -Destination (Join-Path $fixture 'bin\agent.exe')
    Copy-Item -LiteralPath (Resolve-Path -LiteralPath $LibTest).Path -Destination (Join-Path $fixture 'bin\lib-test.exe')
    Copy-Item -LiteralPath (Resolve-Path -LiteralPath $RuntimeTest).Path -Destination (Join-Path $fixture 'bin\runtime-test.exe')
    $next = Join-Path $fixture 'bin\agent-next.exe'
    Copy-Item -LiteralPath $agentPath -Destination $next
    $trailer = [Text.Encoding]::ASCII.GetBytes('AIC SYNTHETIC VERIFIED ARTIFACT TRAILER')
    $stream = [IO.File]::Open($next,[IO.FileMode]::Append,[IO.FileAccess]::Write)
    try { $stream.Write($trailer,0,$trailer.Length) } finally { $stream.Dispose() }
    $python = (Get-Command python).Source
    $mockScript = (Resolve-Path -LiteralPath 'tests/local_policy_persistence_mock_wire.py').Path
    $mockArgs = @(('"{0}"' -f $mockScript), ('"{0}"' -f $mockDir), ('"{0}"' -f $fixture))
    $mock = Start-Process -FilePath $python -ArgumentList $mockArgs -PassThru -RedirectStandardOutput (Join-Path $mockDir 'server.out') -RedirectStandardError (Join-Path $mockDir 'server.err')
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
$agent = Join-Path $base 'bin\agent.exe'
$next = Join-Path $base 'bin\agent-next.exe'
$first = Join-Path $base 'first'
$second = Join-Path $base 'second'
$third = Join-Path $base 'third'
$outside = Join-Path $base 'outside'
$prefix = Join-Path $base 'install'
$legacy = Join-Path $base 'legacy'
$invalid = Join-Path $base 'invalid'
$installed = Join-Path $prefix 'agent.exe'
$launch = Join-Path $prefix 'launch.json'
$credential = Join-Path $prefix 'state\credential.json'
$env:AIC_TLS_CA = Join-Path $base 'synthetic-ca.pem'
$env:TEMP = Join-Path $base 'native-temp'
$env:TMP = $env:TEMP
$report = Join-Path $base 'standard-report.txt'
$failed = $false
function Check([bool]$ok,[string]$label) {
    if (-not $ok) { throw $label }
    Add-Content -LiteralPath $report -Value ("PASS " + $label)
}
function Run-Binary([string]$exe,[string[]]$argv,[bool]$ok=$true,[string]$expected='') {
    $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    try {
        $out = & $exe @argv 2>&1 | ForEach-Object {
            $line = $_.ToString()
            Add-Content -LiteralPath $report -Value ("AGENT " + ($line -replace '[A-Za-z0-9_-]{40,}','[redacted]'))
            $line
        } | Out-String
        $code = $LASTEXITCODE
    } finally { $ErrorActionPreference = $old }
    if ((($code -eq 0) -ne $ok) -or ($expected -and -not $out.Contains($expected))) {
        throw ("unexpected native exit "+$code+" expected "+$expected)
    }
    return $out
}
function Install-Args([string]$where,[string]$sha) {
    return @('install','--prefix',$where,'--sha256',$sha,'--relay',$origin,'--root',$first,'--name','synthetic-local-policy-runtime','--allow-write')
}
try {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    Check ($identity.User.Value -eq $expectedSid -and -not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) 'actual fresh local standard account token'
    foreach ($test in @('lib-test.exe','runtime-test.exe')) {
        $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
        try {
            $resultText = & (Join-Path (Join-Path $base 'bin') $test) local_policy_runtime_ --nocapture 2>&1 | Out-String
            $testCode = $LASTEXITCODE
        } finally { $ErrorActionPreference = $old }
        Add-Content -LiteralPath $report -Value ($resultText -replace '[A-Za-z0-9_-]{40,}','[redacted]')
        $expectedResult = if ($test -eq 'lib-test.exe') { '1 passed; 0 failed;' } else { '2 passed; 0 failed;' }
        Check ($testCode -eq 0 -and $resultText.Contains($expectedResult)) ('native actual standard-account '+$test)
    }
    $utf8 = [Text.UTF8Encoding]::new($false)
    $markers = @{first='PRIMARY';second='SECONDARY';third='THIRD';outside='OUTSIDE'}
    foreach ($name in $markers.Keys) {
        [IO.File]::WriteAllText((Join-Path (Join-Path $base $name) 'fixture.txt'),($markers[$name]+" SENTINEL"+[char]10+"SECOND LINE"+[char]10),$utf8)
    }
    $mutable = Join-Path $second 'mutable.txt'
    [IO.File]::WriteAllText($mutable,'old',$utf8)
    $sections = [Security.AccessControl.AccessControlSections]::Access -bor [Security.AccessControl.AccessControlSections]::Owner -bor [Security.AccessControl.AccessControlSections]::Group
    $acl = [IO.File]::GetAccessControl($mutable)
    Check ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -eq $expectedSid) 'secondary source actually owned by standard user'
    $beforeAcl = $acl.GetSecurityDescriptorSddlForm($sections)
    $oldSha = (Get-FileHash -Algorithm SHA256 -LiteralPath $agent).Hash.ToLower()
    $newSha = (Get-FileHash -Algorithm SHA256 -LiteralPath $next).Hash.ToLower()
    Check ($oldSha -ne $newSha) 'independently hashed native artifact files differ'
    $grants = @('--allow-root-write',$second,'--allow-root-read',$third)
    $null = Run-Binary $agent ((Install-Args $invalid $oldSha)+@('--allow-root-read',$first)) $false 'overlap'
    Check (-not (Test-Path -LiteralPath $invalid)) 'invalid overlap did not create install prefix'
    $null = Run-Binary $agent (Install-Args $legacy $oldSha) $true 'Verified Windows agent installed'
    $v1 = Get-Content -LiteralPath (Join-Path $legacy 'launch.json') -Raw | ConvertFrom-Json
    Check ($v1.version -eq 1 -and -not ($v1.PSObject.Properties.Name -contains 'additional_roots')) 'actual native v1 launch remains legacy schema'
    $null = Run-Binary $agent @('uninstall','--prefix',$legacy)
    $null = Run-Binary $agent ((Install-Args $prefix $oldSha)+$grants) $true 'Verified Windows agent installed'
    $originalText = [IO.File]::ReadAllText($launch)
    $original = $originalText | ConvertFrom-Json
    Check ($original.version -eq 2 -and $original.additional_roots.Count -eq 2 -and $original.additional_roots[0].writable -and -not $original.additional_roots[1].writable) 'actual native v2 stored explicit grants'
    $null = Run-Binary $installed @('remote','--resume-only','--prefix',$prefix) $false 'existing valid device credential'
    Check (-not (Test-Path -LiteralPath $credential)) 'native v2 resume before pair refused'
    $out = Run-Binary $installed @('remote') $true 'Device ready'
    Check ($out.Contains('Pairing code:')) 'actual v2 foreground initial pairing'
    $before = (Get-FileHash -Algorithm SHA256 -LiteralPath $credential).Hash
    $afterAcl = [IO.File]::GetAccessControl($mutable).GetSecurityDescriptorSddlForm($sections)
    Check ($beforeAcl -eq $afterAcl -and [IO.File]::ReadAllText($mutable) -eq 'old plus') 'actual owner/group/DACL and secondary append bytes preserved'
    $journal = Join-Path $prefix '.upgrade.json'
    $j = @{old=$original;new_sha256=$newSha} | ConvertTo-Json -Depth 20 -Compress
    # Create the fixture with the same exact native owner/protected DACL
    # descriptor used by the product, not a post-create ACL conversion.
    Add-Type -TypeDefinition @"
using System;
using System.IO;
using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public static class AicSyntheticJournal {
    [StructLayout(LayoutKind.Sequential)]
    struct SA {
        public int Length;
        public IntPtr Descriptor;
        [MarshalAs(UnmanagedType.Bool)] public bool Inherit;
    }
    [DllImport("advapi32.dll", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)]
    static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(
        string text, uint revision, out IntPtr descriptor, IntPtr size);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)]
    static extern SafeFileHandle CreateFileW(string path, uint access, uint share,
        ref SA security, uint disposition, uint attributes, IntPtr template);
    [DllImport("kernel32.dll", ExactSpelling=true)]
    static extern IntPtr LocalFree(IntPtr value);
    public static void Create(string path, string sid, byte[] bytes) {
        IntPtr descriptor;
        string sddl = "O:" + sid + "D:P(A;;FRFWSD;;;" + sid + ")";
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, out descriptor, IntPtr.Zero))
            throw new Win32Exception(Marshal.GetLastWin32Error());
        try {
            SA sa = new SA { Length=Marshal.SizeOf(typeof(SA)), Descriptor=descriptor, Inherit=false };
            using (SafeFileHandle handle = CreateFileW(path, 0xC0000000u, 0, ref sa, 1, 0x00200080u, IntPtr.Zero)) {
                if (handle.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
                using (FileStream file = new FileStream(handle, FileAccess.Write)) {
                    file.Write(bytes, 0, bytes.Length);
                    file.Flush(true);
                }
            }
        } finally { LocalFree(descriptor); }
    }
}
"@
    [AicSyntheticJournal]::Create($journal,$expectedSid,$utf8.GetBytes($j))
    # Independent raw descriptor inspection: exact native security-relevant
    # facts, not formatting of automatic inheritance control bits.
    function Check-PrivateJournalAcl([string]$path) {
        $sddl = [IO.File]::GetAccessControl($path).GetSecurityDescriptorSddlForm($sections)
        $raw = [Security.AccessControl.RawSecurityDescriptor]::new($sddl)
        $protected = ($raw.ControlFlags -band [Security.AccessControl.ControlFlags]::DiscretionaryAclProtected) -ne 0
        $present = ($raw.ControlFlags -band [Security.AccessControl.ControlFlags]::DiscretionaryAclPresent) -ne 0
        Check ($raw.Owner.Value -eq $expectedSid -and $protected -and $present -and $null -ne $raw.DiscretionaryAcl -and $raw.DiscretionaryAcl.Count -eq 1) ('actual owner-only protected DACL: '+[IO.Path]::GetFileName($path))
        $ace = $raw.DiscretionaryAcl[0]
        Check ($ace.AceType -eq [Security.AccessControl.AceType]::AccessAllowed -and $ace.AceFlags -eq [Security.AccessControl.AceFlags]::None -and $ace.SecurityIdentifier.Value -eq $expectedSid -and $ace.AccessMask -eq 0x0013019f) ('exact native owner ACE mask/flags: '+[IO.Path]::GetFileName($path))
        return $raw
    }
    $launchRaw = Check-PrivateJournalAcl $launch
    $journalRaw = Check-PrivateJournalAcl $journal
    Check ($launchRaw.Group.Value -eq $journalRaw.Group.Value) 'native journal fixture and actual launch have same default group'
    $null = Run-Binary $installed @('remote','--resume-only','--prefix',$prefix) $false 'interrupted upgrade'
    $null = Run-Binary $agent @('upgrade','--prefix',$prefix,'--sha256',$oldSha) $false 'same verified artifact'
    Check ([IO.File]::ReadAllText($launch) -eq $originalText -and (Get-FileHash -Algorithm SHA256 -LiteralPath $installed).Hash.ToLower() -eq $oldSha -and (Get-FileHash -Algorithm SHA256 -LiteralPath $credential).Hash -eq $before) 'wrong interrupted upgrade leaves launch binary and credential unchanged'
    $null = Run-Binary $next @('upgrade','--prefix',$prefix,'--sha256',$newSha,'--from-sha256',$oldSha) $true 'Local authorization and state retained'
    $expected = $originalText.Replace($oldSha,$newSha)
    Check ([IO.File]::ReadAllText($launch) -eq $expected -and -not (Test-Path -LiteralPath $journal) -and (Get-FileHash -Algorithm SHA256 -LiteralPath $credential).Hash -eq $before) 'v2 journal recovery only changed verified firmware checksum, retained exact policy and credential'
    $definition = Run-Binary $installed @('service','--boot','--prefix',$prefix)
    [xml]$task = $definition
    $ns = New-Object Xml.XmlNamespaceManager($task.NameTable)
    $ns.AddNamespace('t','http://schemas.microsoft.com/windows/2004/02/mit/task')
    $exec = $task.SelectSingleNode('//t:Exec',$ns)
    Check ($exec.Arguments.Contains('remote --resume-only --prefix') -and $task.SelectSingleNode('//t:LogonType',$ns).InnerText -eq 'Password' -and $task.SelectSingleNode('//t:UserId',$ns).InnerText -eq $expectedSid) 'generated boot task uses same protected prefix standard user resume-only'
    $prefixArg = $exec.Arguments.Substring('remote --resume-only --prefix '.Length).Trim('"')
    $out = Run-Binary $exec.Command @('remote','--resume-only','--prefix',$prefixArg) $true 'Device ready'
    Check (-not $out.Contains('Pairing code:') -and (Get-FileHash -Algorithm SHA256 -LiteralPath $credential).Hash -eq $before -and [IO.File]::ReadAllText((Join-Path $second 'resumed.txt')) -eq 'RESUMED') 'actual generated native resume-only action restores explicit grants without new pairing'
    $missing = Join-Path $base 'second-missing'
    Rename-Item -LiteralPath $second -NewName 'second-missing'
    $null = Run-Binary $installed @('remote','--resume-only','--prefix',$prefix) $false
    $null = Run-Binary $installed @('service','--boot','--prefix',$prefix) $false
    $null = Run-Binary $installed @('remote','--logout','--prefix',$prefix) $false 'remote logout receipt mismatch'
    Check ((Get-FileHash -Algorithm SHA256 -LiteralPath $credential).Hash -eq $before) 'missing extra root still supports confirmed logout mismatch retention'
    $null = Run-Binary $installed @('remote','--logout','--prefix',$prefix) $true 'saved credential removed'
    Check (-not (Test-Path -LiteralPath $credential)) 'missing extra root confirmed logout removed matching credential'
    Rename-Item -LiteralPath $missing -NewName 'second'
    $null = Run-Binary $installed @('remote','--resume-only','--prefix',$prefix) $false 'existing valid device credential'
    $null = Run-Binary $next @('uninstall','--prefix',$prefix)
    Check (-not (Test-Path -LiteralPath $installed) -and (Test-Path -LiteralPath $launch)) 'v2 uninstall retained private launch'
    $null = Run-Binary $next ((Install-Args $prefix $newSha)+@('--reinstall')) $false 'exactly the same'
    Check ([IO.File]::ReadAllText($launch) -eq $expected -and -not (Test-Path -LiteralPath $installed)) 'reinstall different scope refused without changing launch'
    $null = Run-Binary $next ((Install-Args $prefix $newSha)+$grants+@('--reinstall')) $true 'Verified Windows agent installed'
    Check ([IO.File]::ReadAllText($launch) -eq $expected -and (Get-FileHash -Algorithm SHA256 -LiteralPath $installed).Hash.ToLower() -eq $newSha) 'identical v2 reinstall exact launch preserved'
} catch {
    Add-Content -LiteralPath $report -Value ("FAIL " + ($_.Exception.Message -replace '[A-Za-z0-9_-]{40,}','[redacted]'))
    $failed = $true
} finally {
    foreach ($owned in @($prefix,$legacy,$invalid)) {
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
    $null=$standard.Handle
    Write-Output 'OBSERVATION normal standard-account logon process started'
    $deadline = [DateTime]::UtcNow.AddSeconds(240)
    while (-not $standard.WaitForExit(3000)) {
        Show-Evidence
        if ([DateTime]::UtcNow -ge $deadline) { throw 'standard-user synthetic agent test timed out' }
    }
    Show-Evidence
    if ($null -eq $standard.ExitCode -or $standard.ExitCode -ne 0) { throw 'standard-user actual foreground agent assertions failed' }
    $counts = Get-Content -LiteralPath (Join-Path $mockDir 'stats.json') -Raw | ConvertFrom-Json
    Assert ($counts.start -eq 1 -and $counts.poll -eq 1 -and $counts.ws -eq 2 -and $counts.scope_checks -eq 31 -and $counts.resume_checks -eq 7 -and $counts.shutdown -eq 2 -and $counts.revoke -eq 2 -and $counts.errors -eq 0) 'actual Windows standard-account installed v2 WSS lifecycle counts'
    Get-Content -LiteralPath (Join-Path $mockDir 'server.out') | Write-Output
} catch {
    $primaryFailure = $_.Exception.Message -replace '[A-Za-z0-9_-]{40,}','[redacted]'
    Write-Output ("FAIL primary: " + $primaryFailure)
    Show-Evidence
    $outPath = Join-Path $mockDir 'server.out'
    if (Test-Path -LiteralPath $outPath) { Get-Content -LiteralPath $outPath | Select-Object -Last 20 }
} finally {
    if ($mock -and -not $mock.HasExited) {
        Stop-Process -Id $mock.Id -Force -ErrorAction SilentlyContinue
        if (-not $mock.WaitForExit(10000)) { $cleanupFailures.Add('mock process did not exit') }
    }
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
        if ($standard -and -not $standard.HasExited -and -not $standard.WaitForExit(10000)) {
            $cleanupFailures.Add('standard wrapper still running')
        }
        # Give the actual owner a normal short-logon cleanup after stopping
        # the synthetic agent; even timeout cannot leave inaccessible private
        # state behind. No credential data is read and no elevation is invoked.
        if ((Test-Path -LiteralPath $fixture) -and $cred) {
            try {
                $ownerScript = Join-Path $fixture 'owner-cleanup.ps1'
                $ownerBody = @'
$ErrorActionPreference = 'Stop'
$base = '__FIXTURE__'
foreach ($owned in @((Join-Path $base 'install'),(Join-Path $base 'legacy'),(Join-Path $base 'invalid'))) {
    if (Test-Path -LiteralPath $owned) { Remove-Item -LiteralPath $owned -Recurse -Force -ErrorAction Stop }
    if (Test-Path -LiteralPath $owned) { throw 'synthetic private state retained' }
}
exit 0
'@
                [IO.File]::WriteAllText($ownerScript,$ownerBody.Replace('__FIXTURE__',$fixture),[Text.UTF8Encoding]::new($true))
                $ownerCleanup = Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Credential $cred -LoadUserProfile -WorkingDirectory $fixture -ArgumentList @('-NoProfile','-NonInteractive','-File',('"{0}"' -f $ownerScript)) -PassThru
                $null=$ownerCleanup.Handle
                if (-not $ownerCleanup.WaitForExit(30000)) {
                    Stop-Process -Id $ownerCleanup.Id -Force -ErrorAction SilentlyContinue
                    [void]$ownerCleanup.WaitForExit(10000)
                    $cleanupFailures.Add('standard-owner cleanup timed out')
                } elseif ($null -eq $ownerCleanup.ExitCode -or $ownerCleanup.ExitCode -ne 0) { $cleanupFailures.Add('standard-owner cleanup failed') }
                else { Write-Output 'PASS actual standard owner verified all protected synthetic state removed' }
            } catch { $cleanupFailures.Add('standard-owner cleanup logon failed') }
        }
        # Normal owner cleanup precedes removing the exact synthetic directory.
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
        if (Get-LocalUser -SID ([Security.Principal.SecurityIdentifier]::new($sid)) -ErrorAction SilentlyContinue) {
            $cleanupFailures.Add('synthetic account retained')
        } else { Write-Output 'PASS disposable synthetic account removed' }
        if (Get-CimInstance Win32_UserProfile -Filter "SID='$sid'") {
            $cleanupFailures.Add('synthetic profile retained')
        } else { Write-Output 'PASS disposable synthetic profile removed' }
    } elseif (Test-Path -LiteralPath $fixture) {
        Remove-Item -LiteralPath $fixture -Recurse -Force -ErrorAction SilentlyContinue
    }
    for ($i=0; $i -lt 10 -and (Test-Path -LiteralPath $mockDir); $i++) {
        Remove-Item -LiteralPath $mockDir -Recurse -Force -ErrorAction SilentlyContinue
        Start-Sleep -Milliseconds 300
    }
    if (Test-Path -LiteralPath $fixture) { $cleanupFailures.Add('synthetic fixture directory retained') }
    else { Write-Output 'PASS synthetic agent fixture removed' }
    if (Test-Path -LiteralPath $mockDir) { $cleanupFailures.Add('synthetic mock directory retained') }
    else { Write-Output 'PASS synthetic local mock directory removed' }
    foreach ($failure in $cleanupFailures) { Write-Output ("FAIL cleanup: " + $failure) }
}
if ($primaryFailure -or $cleanupFailures.Count -gt 0) {
    throw 'foreground synthetic diagnostic unsuccessful; see stage evidence and cleanup results above'
}
