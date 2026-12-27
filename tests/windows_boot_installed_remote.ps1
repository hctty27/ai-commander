param([Parameter(Mandatory=$true)][string]$Agent)
$ErrorActionPreference = 'Stop'
if (-not $env:GITHUB_ACTIONS -or -not $env:RUNNER_TEMP) { throw 'CI runner required' }
$agentPath = (Resolve-Path -LiteralPath $Agent).Path
$nonce = [Guid]::NewGuid().ToString('N')
$fixture = Join-Path "$env:SystemDrive\" ("aic-installed-remote-" + $nonce)
$mockDir = Join-Path $env:RUNNER_TEMP ("aic-foreground-mock-" + $nonce)
$userName = "aic" + $nonce.Substring(0,12)
$mock = $null; $standard = $null; $local = $null; $sid = $null; $cred = $null
$primaryFailure = $null
$cleanupFailures = [Collections.Generic.List[string]]::new()
$reported = 0
$bootTask=$null;$batchGranted=$false;$bootDone=$false
function Show-Evidence {
    $reportPath = Join-Path $fixture 'standard-report.txt'
    # The standard-account child appends to its report. Never open it while
    # that writer is alive; read after exit instead to avoid Windows sharing races.
    if ((-not $standard -or $standard.HasExited) -and (Test-Path -LiteralPath $reportPath)) {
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
# Read-only observations of the exact random synthetic SID only.
function Show-ProfileState([string]$Phase,[switch]$RequireAbsent) {
    if($userName -cnotmatch '^aic[0-9a-f]{12}$' -or $sid -cnotmatch '^S-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+$'){throw 'invalid synthetic profile observation target'}
    $profilesKey='HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'
    $profileRoot=[Environment]::ExpandEnvironmentVariables((Get-ItemProperty -LiteralPath $profilesKey -Name ProfilesDirectory).ProfilesDirectory)
    $expectedProfile=[IO.Path]::GetFullPath((Join-Path $profileRoot $userName))
    $profile=Get-CimInstance Win32_UserProfile -Filter "SID='$sid'"
    if($profile){
        if($profile.SID -ne $sid -or $profile.Special -or [IO.Path]::GetFullPath($profile.LocalPath) -ine $expectedProfile){throw 'Refusing nonfixture, noncanonical or special profile'}
    }
    $pathPresent=Test-Path -LiteralPath $expectedProfile
    if($pathPresent -and ((Get-Item -LiteralPath $expectedProfile -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Refusing reparse fixture profile'}
    $hivePresent=Test-Path -LiteralPath ('Registry::HKEY_USERS\'+$sid)
    $classesPresent=Test-Path -LiteralPath ('Registry::HKEY_USERS\'+$sid+'_Classes')
    $keyPresent=Test-Path -LiteralPath (Join-Path $profilesKey $sid)
    Write-Output "PROFILE STAGE '$Phase': cim=$([bool]$profile) loaded=$([bool]$profile.Loaded) refCount=$($profile.RefCount) hive=$hivePresent classes=$classesPresent key=$keyPresent path=$pathPresent"
    if($RequireAbsent){Assert (-not $profile -and -not $hivePresent -and -not $classesPresent -and -not $keyPresent -and -not $pathPresent) 'exact fresh synthetic profile absent before initial logon'}
}
function Native([string]$Executable,[string[]]$Arguments) {
    $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    try { $output = & $Executable @Arguments 2>&1 | Out-String; return @{Code=$LASTEXITCODE;Text=$output} }
    finally { $ErrorActionPreference = $old }
}
try {
    $help = Native $agentPath @('--help')
    Assert ($help.Code -eq 0 -and $help.Text.Contains('Windows x64 foreground device mode') -and $help.Text.Contains('Windows x64 local installation') -and $help.Text.Contains('agent.exe upgrade') -and $help.Text.Contains('installed-agent.exe remote') -and $help.Text.Contains('print Windows interactive task XML only')) 'native Windows help is truthful'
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
    $expected = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $fixture 'agent.exe')).Hash.ToLowerInvariant()
    New-Item -ItemType Directory -Path (Join-Path $fixture 'Allowed') | Out-Null
    [IO.File]::WriteAllText((Join-Path $fixture 'Allowed\fixture.txt'),"SYNTHETIC WINDOWS FOREGROUND")
    [IO.File]::WriteAllText((Join-Path $fixture 'outside.txt'),"OUTSIDE SENTINEL")
    $python = (Get-Command python).Source
    $mockScript = (Resolve-Path -LiteralPath 'tests/windows_boot_mock_wire.py').Path
    $mock = Start-Process -FilePath $python -ArgumentList @(('"{0}"' -f $mockScript), ('"{0}"' -f $mockDir), ('"{0}"' -f (Join-Path $fixture 'release'))) -PassThru -RedirectStandardOutput (Join-Path $mockDir 'server.out') -RedirectStandardError (Join-Path $mockDir 'server.err')
    $readyPath = Join-Path $mockDir 'ready.json'
    for ($i=0; $i -lt 100 -and -not (Test-Path -LiteralPath $readyPath); $i++) {
        if ($mock.HasExited) { throw 'loopback mock failed before ready' }
        Start-Sleep -Milliseconds 200
    }
    $ready = Get-Content -LiteralPath $readyPath -Raw | ConvertFrom-Json
    # Local synthetic script with no secret; use normal local-script policy.
    # Password never appears in commands, environment, logs, or on disk.
    $body = @'
$ErrorActionPreference = 'Stop'
$base = '__FIXTURE__'
# Alternate-credential processes may inherit the administrator environment.
# All transient/profile-like paths for these test wrappers point only to the
# actual synthetic account's disposable fixture, not the runner admin home.
$localHome=Join-Path $base 'ProcessHome'
if(-not [IO.Directory]::Exists($localHome)){[IO.Directory]::CreateDirectory($localHome)|Out-Null}
if((Get-Item -LiteralPath $localHome -Force).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'synthetic process home reparse refused'}
$env:USERPROFILE=$localHome;$env:HOME=$localHome;$env:APPDATA=$localHome;$env:LOCALAPPDATA=$localHome;$env:TEMP=$localHome;$env:TMP=$localHome
$origin = '__ORIGIN__'
$expectedSid = '__SID__'
$digest = '__DIGEST__'
$source = Join-Path $base 'agent.exe'
$allowed = Join-Path $base 'Allowed'
$prefix = Join-Path $base 'Installed & space'
$binary = Join-Path $prefix 'agent.exe'
$config = Join-Path $prefix 'launch.json'
$state = Join-Path $prefix 'state'
$release = Join-Path $base 'release'
$ready = Join-Path $base 'release.ready'
Remove-Item Env:AIC_TLS_CA -ErrorAction SilentlyContinue # this dedicated loopback HTTP fixture only
$report = Join-Path $base 'standard-report.txt'
$credential = Join-Path $state 'credential.json'
$history = Join-Path $state 'tool-history.jsonl'
$child = $null
$failed = $false
function Check([bool]$ok,[string]$label) {
    if (-not $ok) { throw $label }
    Add-Content -LiteralPath $report -Value ("PASS " + $label)
}
function Invoke-Agent([string]$exe,[string[]]$argv) {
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
function Digest([string]$path) {
    $stream = [IO.File]::OpenRead($path)
    try {
        $sha = [Security.Cryptography.SHA256]::Create()
        try { return [BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-','').ToLowerInvariant() }
        finally { $sha.Dispose() }
    } finally { $stream.Dispose() }
}
function Require-Private([string]$path,[uint32]$mask) {
    if ([IO.Directory]::Exists($path)) { $acl = [IO.Directory]::GetAccessControl($path) }
    else { $acl = [IO.File]::GetAccessControl($path) }
    $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    $rules = @($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
    Check ($owner -eq $expectedSid -and $acl.AreAccessRulesProtected -and $rules.Count -eq 1 -and $rules[0].IdentityReference.Value -eq $expectedSid -and [uint32]$rules[0].FileSystemRights -eq $mask -and $rules[0].AccessControlType -eq 'Allow') ('private owner-only exact ACL on ' + [IO.Path]::GetFileName($path))
}
function Verify-Result($r,[bool]$success,[string]$message,[string]$label) {
    $ok = (($r.Code -eq 0) -eq $success) -and $r.Text.Contains($message)
    if (-not $ok) { Add-Content -LiteralPath $report -Value ("DIAGNOSTIC " + ($r.Text -replace '[A-Za-z0-9_-]{40,}','[redacted]')) }
    Check $ok $label
}
try {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    Check ($identity.User.Value -eq $expectedSid -and -not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) 'actual fresh local standard account token'
    Check ((Digest $source) -eq $digest) 'source matches independent parent checksum'
    $r = Invoke-Agent $source @('install','--prefix',$prefix,'--sha256',$digest,'--relay',$origin,'--root',$allowed,'--name','synthetic-windows-foreground')
    Check ($r.Code -eq 0 -and (Digest $binary) -eq $digest) 'actual native installation and exact artifact digest'
    Require-Private $binary 0x1301bf
    Require-Private $config 0x13019f
    Require-Private $state 0x1f01ff
    $configDigest = Digest $config
    $scheduler=New-Object -ComObject 'Schedule.Service'
    $scheduler.Connect()
    $folder=$scheduler.GetFolder('\')
    $taskName='AIC-Published-XML-'+([IO.Path]::GetFileName($base).Split('-')[-1])
    $beforeNames=@($folder.GetTasks(1) | ForEach-Object {$_.Name})
    $percentPrefix=Join-Path $base 'Installed %AIC_SYNTHETIC%'
    $percentInstall=Invoke-Agent $source @('install','--prefix',$percentPrefix,'--sha256',$digest,'--relay',$origin,'--root',$allowed,'--name','synthetic-windows-foreground')
    Check ($percentInstall.Code -eq 0) 'verified literal percent fixture installed'
    try {
        $percent=Invoke-Agent $source @('service','--prefix',$percentPrefix)
        Verify-Result $percent $false 'must not contain percent signs' 'Task Scheduler environment expansion path refused'
    } finally {
        Remove-Item -LiteralPath $percentPrefix -Recurse -Force
    }
    $bad=Invoke-Agent $binary @('service','--allow-write')
    Verify-Result $bad $false 'expected only optional --prefix ABS' 'print-only service refuses extra flags'
    $r=Invoke-Agent $source @('service','--prefix',$prefix)
    Check ($r.Code -eq 0) 'native service external invocation prints XML'
    [xml]$taskXml=$r.Text
    $ns=[Xml.XmlNamespaceManager]::new($taskXml.NameTable)
    $ns.AddNamespace('t','http://schemas.microsoft.com/windows/2004/02/mit/task')
    $command=$taskXml.SelectSingleNode('//t:Command',$ns).InnerText
    $arguments=$taskXml.SelectSingleNode('//t:Arguments',$ns).InnerText
    $working=$taskXml.SelectSingleNode('//t:WorkingDirectory',$ns).InnerText
    Check ($command -ceq ('\\?\'+$binary) -and $working -ceq ('\\?\'+$prefix) -and $arguments -ceq ('remote --prefix "'+$working+'"')) 'printed XML actual literal command/prefix with space and ampersand'
    Check ($taskXml.SelectSingleNode('//t:UserId',$ns).InnerText -eq $expectedSid -and $taskXml.SelectSingleNode('//t:LogonType',$ns).InnerText -eq 'InteractiveToken' -and $taskXml.SelectSingleNode('//t:RunLevel',$ns).InnerText -eq 'LeastPrivilege') 'printed exact current owner passwordless interactive principal'
    Check ($null -eq $taskXml.SelectSingleNode('//t:Password',$ns) -and $null -eq $taskXml.SelectSingleNode('//t:Triggers',$ns) -and $null -eq $taskXml.SelectSingleNode('//t:RestartOnFailure',$ns)) 'printed definition no password, automatic trigger or auto restart'
    Check ((@($folder.GetTasks(1)|ForEach-Object {$_.Name}) -join '|') -ceq ($beforeNames -join '|')) 'print-only did not register task'
    $own=Invoke-Agent $binary @('service')
    Check ($own.Code -eq 0 -and $own.Text.Trim() -ceq $r.Text.Trim()) 'installed default prefix prints same exact XML'
    # CI-only registration of the exact product XML, no Run() invocation:
    # actual start was unproved on this runner with InteractiveToken.
    $ownedTask=$null
    try {
        $ownedTask=$folder.RegisterTask($taskName,$r.Text,2,$expectedSid,$null,3,$null)
        Check ($ownedTask.Name -ceq $taskName) 'native Scheduler accepted exact printed XML'
        $def=$ownedTask.Definition
        Check ($def.Principal.LogonType -eq 3 -and $def.Principal.RunLevel -eq 0 -and $def.Actions.Count -eq 1 -and $def.Actions.Item(1).Path -ceq $command -and $def.Actions.Item(1).Arguments -ceq $arguments -and $def.Actions.Item(1).WorkingDirectory -ceq $working) 'registered actual exact action/principal, no credential'
        $sd=[Security.AccessControl.RawSecurityDescriptor]::new($ownedTask.GetSecurityDescriptor(4))
        $allowedSids=@($sd.DiscretionaryAcl|ForEach-Object {$_.SecurityIdentifier.Value}|Sort-Object -Unique)
        Check ($allowedSids.Count -eq 2 -and $allowedSids -contains $expectedSid -and $allowedSids -contains 'S-1-5-18') 'registered exact user plus SYSTEM task DACL'
        Check ($ownedTask.State -eq 3 -and $def.Triggers.Count -eq 0 -and $def.Settings.RestartCount -eq 0) 'native task remains Ready without launch'
    } finally {
        if($ownedTask){$folder.DeleteTask($taskName,0)}
    }
    Check (-not (@($folder.GetTasks(1)|ForEach-Object {$_.Name}) -contains $taskName)) 'CI owner deleted exact synthetic task'
    Check ((Digest $config) -eq $configDigest -and -not (Test-Path -LiteralPath $credential)) 'service printing and registration fixture preserved launch and credentials'

    $r = Invoke-Agent $source @('remote','--prefix',$prefix)
    Verify-Result $r $false 'actual installed executable' 'external same-byte executable cannot run installed remote'
    $unpairedBoot=Invoke-Agent $binary @('service','--boot')
    Verify-Result $unpairedBoot $false 'requires existing paired device credential' 'unpaired boot definition refused'
    $r = Invoke-Agent $binary @('remote','--allow-write')
    Verify-Result $r $false 'expected remote [--resume-only | --logout] [--prefix ABS]' 'remote cannot override installed permissions'
    $journal = Join-Path $prefix '.upgrade.json'
    [IO.File]::WriteAllText($journal,'synthetic pending')
    $bad = Invoke-Agent $binary @('service')
    Verify-Result $bad $false 'interrupted upgrade' 'pending journal prevents task print'
    $r = Invoke-Agent $binary @('remote')
    Verify-Result $r $false 'interrupted upgrade' 'pending upgrade prevents remote startup'
    Remove-Item -LiteralPath $journal -Force
    $saved = [IO.File]::ReadAllBytes($config)
    try {
        $text = [Text.Encoding]::UTF8.GetString($saved)
        [IO.File]::WriteAllText($config,$text.Replace($digest,('0' * 64)),[Text.UTF8Encoding]::new($false))
        $bad = Invoke-Agent $binary @('service')
        Verify-Result $bad $false 'checksum mismatch' 'changed receipt prevents task print'
        $r = Invoke-Agent $binary @('remote')
        Verify-Result $r $false 'checksum mismatch' 'wrong launch checksum prevents remote startup'
    } finally { [IO.File]::WriteAllBytes($config,$saved) }
    Check ((Digest $config) -eq $configDigest) 'synthetic launch receipt restored byte for byte'
    $alias = Join-Path $prefix 'alias.exe'
    & cmd.exe /d /c mklink /H $alias $binary | Out-Null
    Check ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $alias)) 'synthetic hardlink exists'
    try {
        $r = Invoke-Agent $binary @('remote')
        Verify-Result $r $false 'single-link' 'hardlinked installed image rejected'
    } finally { Remove-Item -LiteralPath $alias -Force }
    Check (-not (Test-Path -LiteralPath $credential)) 'all invalid invocations failed before pairing'
    $stdout = Join-Path $base 'installed.out'; $stderr = Join-Path $base 'installed.err'
    $child = Start-Process -FilePath $binary -ArgumentList @('remote') -WorkingDirectory $prefix -PassThru -RedirectStandardOutput $stdout -RedirectStandardError $stderr
    # Retain the real process handle before the child exits. Start-Process
    # can otherwise expose an exited process object without its exit code.
    $null=$child.Handle
    $deadline = [DateTime]::UtcNow.AddSeconds(20)
    while (-not (Test-Path -LiteralPath $ready) -and -not $child.HasExited -and [DateTime]::UtcNow -lt $deadline) { Start-Sleep -Milliseconds 100 }
    if (-not (Test-Path -LiteralPath $ready)) {
        foreach ($log in @($stdout,$stderr)) {
            if (Test-Path -LiteralPath $log) { Get-Content -LiteralPath $log | ForEach-Object { Add-Content -LiteralPath $report -Value ("AGENT " + ($_ -replace '[A-Za-z0-9_-]{40,}','[redacted]')) } }
        }
    }
    Check ((Test-Path -LiteralPath $ready) -and -not $child.HasExited) 'actual installed default remote WS ready with barrier held'
    $moved = Join-Path $prefix 'moved.exe'
    $renamed = $false
    try { [IO.File]::Move($binary,$moved); $renamed=$true }
    catch {}
    if ($renamed) { [IO.File]::Move($moved,$binary) }
    Check (-not $renamed) 'active installed handle denies same-owner image rename'
    $writer = $null
    try { $writer=[IO.File]::Open($binary,[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete)) } catch {}
    $writable = $null -ne $writer
    if ($writer) { $writer.Dispose() }
    Check (-not $writable) 'active installed handle denies same-owner write open'
    $bad = Invoke-Agent $source @('service','--prefix',$prefix)
    Verify-Result $bad $false 'another process uses this device state' 'active device refuses stopped-only task print'
    $r = Invoke-Agent $source @('uninstall','--prefix',$prefix)
    Verify-Result $r $false 'another process uses this device state' 'live locked state rejects external uninstall'
    $r = Invoke-Agent $source @('upgrade','--prefix',$prefix,'--sha256',$digest)
    Verify-Result $r $false 'another process uses this device state' 'live locked state rejects external upgrade'
    Check ((Digest $binary) -eq $digest -and (Digest $config) -eq $configDigest -and -not (Test-Path -LiteralPath $journal)) 'failed live lifecycle attempts retained exact receipts and image'
    [IO.File]::WriteAllText($release,'continue synthetic mock')
    Check ($child.WaitForExit(25000)) 'actual installed remote exits after mock shutdown'
    $out = ''
    foreach ($log in @($stdout,$stderr)) {
        $out += [IO.File]::ReadAllText($log)
        Get-Content -LiteralPath $log | ForEach-Object { Add-Content -LiteralPath $report -Value ("AGENT " + ($_ -replace '[A-Za-z0-9_-]{40,}','[redacted]')) }
    }
    $child.WaitForExit()
    $child.Refresh()
    $actualExit = $child.ExitCode
    Add-Content -LiteralPath $report -Value ("OBSERVATION installed child exit code: " + $actualExit)
    Check ($null -ne $actualExit -and $actualExit -eq 0 -and $out.Contains('Device ready') -and $out.Contains('Pairing code:')) 'actual installed pairing and shutdown succeeded'
    [IO.File]::Move($binary,$moved)
    [IO.File]::Move($moved,$binary)
    Check ((Digest $binary) -eq $digest) 'after shutdown held installed executable rename lock released'
    Require-Private $credential 0x13019f
    Require-Private $history 0x13019f
    $r=Invoke-Agent $binary @('service','--boot','--prefix',$prefix)
    Check ($r.Code -eq 0) 'paired stopped owner emits boot definition'
    [xml]$bootXml=$r.Text
    $bootNs=[Xml.XmlNamespaceManager]::new($bootXml.NameTable);$bootNs.AddNamespace('t','http://schemas.microsoft.com/windows/2004/02/mit/task')
    $bootWorking=$bootXml.SelectSingleNode('//t:WorkingDirectory',$bootNs).InnerText
    $bootCommand=$bootXml.SelectSingleNode('//t:Command',$bootNs).InnerText
    $bootArgs=$bootXml.SelectSingleNode('//t:Arguments',$bootNs).InnerText
    Check ($bootWorking -ceq ('\\?\'+$prefix) -and $bootCommand -ceq ('\\?\'+$binary) -and $bootArgs -ceq ('remote --resume-only --prefix "'+$bootWorking+'"')) 'exact extended DOS boot action from product'
    [IO.File]::WriteAllText((Join-Path $base 'boot.xml'),$r.Text,[Text.UTF8Encoding]::new($false))
    [IO.File]::WriteAllText((Join-Path $base 'boot.ready'),'ready')
    $bootDeadline=[DateTime]::UtcNow.AddSeconds(65)
    while(!(Test-Path -LiteralPath (Join-Path $base 'boot.done')) -and !(Test-Path -LiteralPath (Join-Path $base 'boot.failed')) -and [DateTime]::UtcNow -lt $bootDeadline){Start-Sleep -Milliseconds 200}
    Check (Test-Path -LiteralPath (Join-Path $base 'boot.done')) 'parent verified actual boot task demand-start and removal'
    Check (Test-Path -LiteralPath $credential) 'resume-only task retained pairing credential'
    $r = Invoke-Agent $binary @('remote','--logout','--prefix',$prefix)
    Verify-Result $r $false 'remote logout receipt mismatch' 'installed remote rejects mismatched mock logout receipt'
    Check (Test-Path -LiteralPath $credential) 'mismatch retained credential'
    $r = Invoke-Agent $binary @('remote','--prefix',$prefix,'--logout')
    Verify-Result $r $true 'saved credential removed' 'installed remote matching mock receipt removes credential'
    Check (-not (Test-Path -LiteralPath $credential) -and (Test-Path -LiteralPath $history)) 'logout retained actual history only'
    $r = Invoke-Agent $binary @('remote','--logout')
    Verify-Result $r $true 'No saved device credential' 'repeat installed logout no new remote request'
    Check ((Digest $config) -eq $configDigest) 'installed launch receipt unchanged throughout'
    $r = Invoke-Agent $source @('uninstall','--prefix',$prefix)
    Check ($r.Code -eq 0 -and -not (Test-Path -LiteralPath $binary) -and (Test-Path -LiteralPath $config) -and (Test-Path -LiteralPath $history)) 'stopped external uninstall retains config and history'
} catch {
    Add-Content -LiteralPath $report -Value ("FAIL " + ($_.Exception.Message -replace '[A-Za-z0-9_-]{40,}','[redacted]'))
    $failed = $true
} finally {
    if ($child -and -not $child.HasExited) {
        try { [IO.File]::WriteAllText($release,'cleanup'); if (-not $child.WaitForExit(3000)) { Stop-Process -Id $child.Id -Force; $null=$child.WaitForExit(10000) } }
        catch { $failed=$true }
    }
    if (Test-Path -LiteralPath $prefix) {
        try {
            if (Test-Path -LiteralPath $state) { Remove-Item -LiteralPath $state -Recurse -Force -ErrorAction Stop }
            Remove-Item -LiteralPath $prefix -Recurse -Force -ErrorAction Stop
        }
        catch { Add-Content -LiteralPath $report -Value 'FAIL standard-user fixture cleanup'; $failed=$true }
    }
}
if ($failed) { exit 1 }
exit 0
'@
    $body = $body.Replace('__FIXTURE__',$fixture).Replace('__ORIGIN__',$ready.origin).Replace('__SID__',$sid).Replace('__DIGEST__',$expected)
    # CreateProcessWithLogonW has a small command-line bound. Use a short
    # -File invocation, not an oversized encoded command. No policy bypass.
    $scriptPath = Join-Path $fixture 'standard-test.ps1'
    [IO.File]::WriteAllText($scriptPath,$body,[Text.UTF8Encoding]::new($true))
    Show-ProfileState 'before initial credential process' -RequireAbsent
    $standard = Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Credential $cred -WorkingDirectory $fixture -ArgumentList @('-NoProfile','-NonInteractive','-File',('"{0}"' -f $scriptPath)) -PassThru
    $null=$standard.Handle
    Write-Output 'OBSERVATION normal standard-account logon process started'
    $deadline = [DateTime]::UtcNow.AddSeconds(120)
    while (-not $standard.WaitForExit(1000)) {
        if(!$bootDone -and (Test-Path -LiteralPath (Join-Path $fixture 'boot.ready'))){
           Show-ProfileState 'before synthetic batch logon check'
           Add-Type -Path (Resolve-Path 'tests/windows_boot_task_test_rights.cs')
           $prior=@([SyntheticLogonRights]::Rights($userName,$sid))
           $batch=[SyntheticLogonRights]::Logon($userName,$sid,$cred.Password,4)
           if($batch -eq 1385 -and $prior -notcontains 'SeBatchLogonRight' -and $prior -notcontains 'SeDenyBatchLogonRight'){
              $batchGranted=$true
              [SyntheticLogonRights]::ChangeBatchRight($userName,$sid,$true)
              $batch=[SyntheticLogonRights]::Logon($userName,$sid,$cred.Password,4)
           }
           Assert ($batch -eq 0) 'native batch logon permitted for synthetic account'
           Show-ProfileState 'after batch logon check before task registration'
           $def=Join-Path $fixture 'boot.xml'
           $prefix=Join-Path $fixture 'Installed & space'
           $sha=[Security.Cryptography.SHA256]::Create();try{$id=[BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($sid+'|'+'\\?\'+$prefix))).Replace('-','').Substring(0,24)}finally{$sha.Dispose()}
           $taskName="AI-Commander-Boot-$id"
           $bootSvc=New-Object -ComObject Schedule.Service;$bootSvc.Connect();$bootFolder=$bootSvc.GetFolder('\')
           $registration=(Resolve-Path 'scripts/windows-boot-task.ps1').Path
           # Read-only exact synthetic-path probes; do not open private state or change ACL.
           $adminHashDenied=$false
           foreach($probe in @('definition','prefix','image','image-hash','scheduler-open')){
              try {
                  switch($probe){
                    'definition' { $null=Get-Item -LiteralPath $def; $null=Get-Content -LiteralPath $def -Raw }
                    'prefix' { $null=Resolve-Path -LiteralPath $prefix; $null=Get-Item -LiteralPath $prefix }
                    'image' { $null=Get-Item -LiteralPath (Join-Path $prefix 'agent.exe') }
                    'image-hash' { $nativeHash=Get-FileHash -LiteralPath (Join-Path $prefix 'agent.exe') -Algorithm SHA256; Write-Host ('Owned hash matches pinned fixture='+($nativeHash.Hash -ieq $expected)) }
                    'scheduler-open' { $readOnlyScheduler=New-Object -ComObject Schedule.Service; $readOnlyScheduler.Connect(); $null=$readOnlyScheduler.GetFolder('\') }
                  }
                  Write-Host "Owned diagnostic $probe succeeded"
                  if($probe -eq 'image-hash'){throw 'Unexpected admin read access to owner protected image'}
              } catch {
                  $ex=$_.Exception; while($ex){if($probe -eq 'image-hash' -and (($ex.HResult -band 0xffffffffL) -eq 0x80070005L)){$adminHashDenied=$true};Write-Host ('Owned diagnostic '+$probe+' type='+$ex.GetType().FullName+' HRESULT=0x'+$ex.HResult.ToString('X8'));$ex=$ex.InnerException}
              }
           }
           Assert $adminHashDenied 'administrator cannot read privately owned installed image directly'
           # Mock only interactive prompts, using this disposable account secure password in memory.
           # Execute only the exact trusted pure validator function from the script AST.
           $tokens=$null;$parseErrors=$null
           $ast=[System.Management.Automation.Language.Parser]::ParseFile($registration,[ref]$tokens,[ref]$parseErrors)
           Assert ($parseErrors.Count -eq 0) 'DACL validator source parses'
           $validator=$ast.FindAll({param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Confirm-TaskDacl'},$true)
           Assert ($validator.Count -eq 1) 'exact pure DACL validator exists'
           . ([scriptblock]::Create($validator[0].Extent.Text))
           $good="O:BAD:P(A;;0x001F01FF;;;SY)(A;;0x001F01FF;;;BA)(A;;0x001200A9;;;$sid)"
           Confirm-TaskDacl ([Security.AccessControl.RawSecurityDescriptor]::new($good)) $sid
           Assert $true 'normalized exact task ACL accepted'
           foreach($badSddl in @(
               $good.Replace('0x001200A9','0x001200AB'),
               $good.Replace('0x001200A9','0x001F01FF'),
               $good.Replace('0x001200A9','0x00120089'),
               $good.Replace(';;;BA)',';;;SY)'),
               $good.Replace('A;;0x001200A9','A;OI;0x001200A9'),
               $good.Replace('A;;0x001200A9','D;;0x001200A9'),
               $good.Replace('O:BA','O:SY'),
               $good.Replace('D:P','D:')
           )){
               $rejected=$false
               try{Confirm-TaskDacl ([Security.AccessControl.RawSecurityDescriptor]::new($badSddl)) $sid}catch{$rejected=$true}
               Assert $rejected 'adversarial task ACL rejected'
           }
           try {
               $cancelled=$false
               try{
                   & { function Read-Host { param([string]$Prompt,[switch]$AsSecureString) if($AsSecureString){throw 'cancel must not request password'};return 'NO' }; & $registration -Definition $def -Sha256 $expected -Action InstallAndStart }
               }catch{$cancelled=$_.Exception.Message.Contains('Cancelled')}
               Assert ($cancelled -and -not(@($bootFolder.GetTasks(1)|ForEach-Object {$_.Name}) -contains $taskName)) 'persistent registration cancellation creates no task'
               # Execute actual fixed elevated bootstrap under this disposable
               # administrator. Mock only release transport and local prompts.
               $installerSource=[IO.File]::ReadAllText((Resolve-Path 'scripts/install-remote-windows-persistent.ps1').Path)
               $bootstrapMatch=[regex]::Match($installerSource,'(?s)\$fixedBootstrap=@''\r?\n(.*?)\r?\n''@')
               Assert $bootstrapMatch.Success 'exact embedded elevated bootstrap located'
               $packageDir=Join-Path $fixture 'admin-fixture-package'
               New-Item -ItemType Directory -Path $packageDir | Out-Null
               Copy-Item -LiteralPath $registration -Destination (Join-Path $packageDir 'windows-boot-task.ps1')
               Add-Type -AssemblyName System.IO.Compression.FileSystem
               $fixturePackage=Join-Path $fixture 'synthetic-admin-package.zip'
               [IO.Compression.ZipFile]::CreateFromDirectory($packageDir,$fixturePackage)
               $fixtureUrl='https://github.com/hctty27/ai-commander/releases/download/v0.1.0-preview.999/ai-commander-v0.1.0-preview.999-windows-x64-agent.zip'
               $plan=@{OwnerSid=$sid;Definition=$def;Url=$fixtureUrl;ArchiveHash=(Get-FileHash -LiteralPath $fixturePackage -Algorithm SHA256).Hash.ToLowerInvariant();ArchiveLength=(Get-Item -LiteralPath $fixturePackage).Length;AgentHash=$expected;HelperHash=(Get-FileHash -LiteralPath $registration -Algorithm SHA256).Hash.ToLowerInvariant()}
               $adminRoot=[Environment]::GetFolderPath('ProgramFiles')
               $beforeAdminStages=@(Get-ChildItem -LiteralPath $adminRoot -Filter 'AI-Commander-Setup-*' -Force|ForEach-Object {$_.Name}|Sort-Object)
               $savedEnv=@{}
               foreach($var in @('TEMP','TMP','HOME','USERPROFILE','APPDATA','LOCALAPPDATA','PSModulePath','Path')){$savedEnv[$var]=[Environment]::GetEnvironmentVariable($var,'Process')}
               try{
                   & {
                       function Read-Host {param([string]$Prompt,[switch]$AsSecureString) if($AsSecureString){return $cred.Password.Copy()};return 'YES'}
                       function Invoke-WebRequest {
                           param([string]$Uri,[switch]$UseBasicParsing,[string]$OutFile,[int]$TimeoutSec,[int]$MaximumRedirection)
                           if($Uri -cne $fixtureUrl){throw 'fixture transport forbids any outside request'}
                           Copy-Item -LiteralPath $fixturePackage -Destination $OutFile
                       }
                       & ([scriptblock]::Create($bootstrapMatch.Groups[1].Value))
                   }
               }finally{
                   foreach($var in $savedEnv.Keys){[Environment]::SetEnvironmentVariable($var,$savedEnv[$var],'Process')}
               }
               $afterAdminStages=@(Get-ChildItem -LiteralPath $adminRoot -Filter 'AI-Commander-Setup-*' -Force|ForEach-Object {$_.Name}|Sort-Object)
               Assert (($beforeAdminStages -join '|') -ceq ($afterAdminStages -join '|')) 'actual private admin staging directory removed after verified task start'
           } catch {
               $sourceName=[IO.Path]::GetFileName($_.InvocationInfo.ScriptName)
               Write-Host "Owned registration failure source=$sourceName line=$($_.InvocationInfo.ScriptLineNumber) errorId=$($_.FullyQualifiedErrorId)"
               # No PositionMessage, bound parameters, exception details or credentials printed.
               $ex=$_.Exception; while($ex){Write-Host ('Owned registration exception='+$ex.GetType().FullName+' HRESULT=0x'+$ex.HResult.ToString('X8'));$ex=$ex.InnerException}
               throw
           }
           $bootTask=$bootFolder.GetTask($taskName)
           Assert ($bootTask.Definition.Triggers.Item(1).Type -eq 8 -and $bootTask.Definition.Principal.RunLevel -eq 0) 'product registered BootTrigger LeastPrivilege'
           Assert ($bootTask.State -eq 4) 'product helper actually demand-started exact registered ordinary-account task'
           $bootReady=Join-Path $fixture 'release.boot-ready'
           $bootRelease=Join-Path $fixture 'release.boot-release'
           $readyDeadline=[DateTime]::UtcNow.AddSeconds(15)
           while(-not(Test-Path -LiteralPath $bootReady) -and [DateTime]::UtcNow -lt $readyDeadline){Start-Sleep -Milliseconds 100}
           Assert (Test-Path -LiteralPath $bootReady) 'actual background task reached paired mock relay without a new pairing'
           Show-ProfileState 'during running background batch task'
           $removeRefused=$false
           try{& { function Read-Host {param([string]$Prompt,[switch]$AsSecureString) return 'YES'}; & $registration -Definition $def -Sha256 $expected -Action Remove }}
           catch{$removeRefused=$_.Exception.Message.Contains('running or queued task')}
           Assert ($removeRefused -and $bootFolder.GetTask($taskName).State -eq 4) 'active background task removal refuses without force-stop'
           [IO.File]::WriteAllText($bootRelease,'continue synthetic persistent task')

           $end=[DateTime]::UtcNow.AddSeconds(40)
           do {
             Start-Sleep -Milliseconds 250
             $bootTask=$bootFolder.GetTask($taskName)
             $counts=Get-Content -LiteralPath (Join-Path $mockDir 'stats.json') -Raw | ConvertFrom-Json
           } while([DateTime]::UtcNow -lt $end -and ($bootTask.State -ne 3 -or $bootTask.LastTaskResult -ne 0 -or $counts.shutdown -lt 2))
           Assert ($bootTask.State -eq 3 -and $bootTask.LastTaskResult -eq 0 -and $counts.ws -eq 2 -and $counts.start -eq 1 -and $counts.shutdown -eq 2 -and $counts.errors -eq 0) 'actual paired remote task completed mock wire once without pairing'
           & { function Read-Host { param([string]$Prompt,[switch]$AsSecureString) return 'YES' }; & $registration -Definition $def -Sha256 $expected -Action Remove }
           $bootTask=$null
           Show-ProfileState 'after task completed and exact task removed'
           [IO.File]::WriteAllText((Join-Path $fixture 'boot.done'),'done')
           $bootDone=$true
        }
        Show-Evidence
        if ([DateTime]::UtcNow -ge $deadline) { throw 'standard-user synthetic agent test timed out' }
    }
    Show-Evidence
    if ($standard.ExitCode -ne 0) { throw 'standard-user actual foreground agent assertions failed' }
    Show-ProfileState 'after initial ordinary wrapper exited'
    $counts = Get-Content -LiteralPath (Join-Path $mockDir 'stats.json') -Raw | ConvertFrom-Json
    Assert ($counts.start -eq 1 -and $counts.poll -eq 1 -and $counts.ws -eq 2 -and $counts.read -eq 2 -and $counts.escape -eq 2 -and $counts.usage -eq 2 -and $counts.shutdown -eq 2 -and $counts.revoke -eq 2 -and $counts.errors -eq 0) 'loopback MOCK HTTP wire counts: one pair, two ready/read/escape/history/shutdown, two revoke receipts, no errors'
    Assert $bootDone 'native registered task actual agent lifecycle completed; no reboot proof'
    Write-Output 'Synthetic loopback HTTP wire; pre-login boot not yet tested.'
} catch {
    $primaryFailure = $_.Exception.Message -replace '[A-Za-z0-9_-]{40,}','[redacted]'
    Write-Output ("FAIL primary: " + $primaryFailure)
    Show-Evidence
    $outPath = Join-Path $mockDir 'server.out'
    if (Test-Path -LiteralPath $outPath) { Get-Content -LiteralPath $outPath | Select-Object -Last 20 }
} finally {
    if($bootTask){try{$bootTask.Stop(0);$bootFolder.DeleteTask($taskName,0)}catch{$cleanupFailures.Add('owned boot task cleanup failed')}}
    if(!$bootDone -and (Test-Path -LiteralPath $fixture)){[IO.File]::WriteAllText((Join-Path $fixture 'boot.failed'),'failed')}
    if ($mock -and -not $mock.HasExited) {
        Stop-Process -Id $mock.Id -Force -ErrorAction SilentlyContinue
        if (-not $mock.WaitForExit(10000)) { $cleanupFailures.Add('mock process did not exit') }
    }
    if ($sid) {
        if ($standard -and -not $standard.HasExited -and -not $standard.WaitForExit(10000)) {
            $cleanupFailures.Add('standard wrapper still running')
        }
        # Capture any remaining report after stopping the writer, before cleanup.
        Show-Evidence
        # Give the actual owner a normal short-logon cleanup after stopping
        # the synthetic agent; even timeout cannot leave inaccessible private
        # state behind. No credential data is read and no elevation is invoked.
        if ((Test-Path -LiteralPath $fixture) -and $cred) {
            try {
                $ownerScript = Join-Path $fixture 'owner-cleanup.ps1'
                $ownerBody = @'
$ErrorActionPreference = 'Stop'
$base = '__FIXTURE__'
# Alternate-credential processes may inherit the administrator environment.
# All transient/profile-like paths for these test wrappers point only to the
# actual synthetic account's disposable fixture, not the runner admin home.
$localHome=Join-Path $base 'ProcessHome'
if(-not [IO.Directory]::Exists($localHome)){[IO.Directory]::CreateDirectory($localHome)|Out-Null}
if((Get-Item -LiteralPath $localHome -Force).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'synthetic process home reparse refused'}
$env:USERPROFILE=$localHome;$env:HOME=$localHome;$env:APPDATA=$localHome;$env:LOCALAPPDATA=$localHome;$env:TEMP=$localHome;$env:TMP=$localHome
$expectedSid='__SID__'
$owner=[Security.Principal.WindowsIdentity]::GetCurrent()
$principal=[Security.Principal.WindowsPrincipal]::new($owner)
if($owner.User.Value -ne $expectedSid -or $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'cleanup requires exact fresh ordinary owner token'}
$name='AIC-Published-XML-'+([IO.Path]::GetFileName($base).Split('-')[-1])
$svc=New-Object -ComObject 'Schedule.Service';$svc.Connect();$folder=$svc.GetFolder('\')
$task=$null
try{$task=$folder.GetTask($name)}catch{
    if(('{0:X8}' -f ([uint32]([int64]$_.Exception.HResult -band 0xffffffffL))) -notin @('80070002','8004130F')){
        $inner=$_.Exception.InnerException
        if(-not $inner -or ('{0:X8}' -f ([uint32]([int64]$inner.HResult -band 0xffffffffL))) -notin @('80070002','8004130F')){throw}
    }
}
if($task){$folder.DeleteTask($name,0)}
foreach ($owned in @((Join-Path $base 'Installed & space\state'),(Join-Path $base 'Installed & space'),(Join-Path $base 'Installed %AIC_SYNTHETIC%'))) {
    if (Test-Path -LiteralPath $owned) { Remove-Item -LiteralPath $owned -Recurse -Force -ErrorAction Stop }
    if (Test-Path -LiteralPath $owned) { throw 'synthetic private state retained' }
}
exit 0
'@
                [IO.File]::WriteAllText($ownerScript,$ownerBody.Replace('__FIXTURE__',$fixture).Replace('__SID__',$sid),[Text.UTF8Encoding]::new($true))
                # Filesystem and exact task cleanup need the owner token, not a second
                # loaded profile after task completion.
                $ownerCleanup = Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Credential $cred -WorkingDirectory $fixture -ArgumentList @('-NoProfile','-NonInteractive','-File',('"{0}"' -f $ownerScript)) -PassThru
                $null=$ownerCleanup.Handle
                if (-not $ownerCleanup.WaitForExit(30000)) {
                    Stop-Process -Id $ownerCleanup.Id -Force -ErrorAction SilentlyContinue
                    [void]$ownerCleanup.WaitForExit(10000)
                    $cleanupFailures.Add('standard-owner cleanup timed out')
                } elseif ($null -eq $ownerCleanup.ExitCode -or $ownerCleanup.ExitCode -ne 0) { $cleanupFailures.Add('standard-owner cleanup failed, exit code: ' + $ownerCleanup.ExitCode) }
                else { Write-Output 'PASS actual standard owner verified all protected synthetic state removed' }
                if($ownerCleanup.HasExited){$ownerCleanup.Dispose()}
                Show-ProfileState 'after exact owner cleanup wrapper exited'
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
        if($batchGranted){
            [SyntheticLogonRights]::ChangeBatchRight($userName,$sid,$false)
            Assert (@([SyntheticLogonRights]::Rights($userName,$sid)) -notcontains 'SeBatchLogonRight') 'only synthetic batch right removed'
        }
        # Release only owned task COM references and completed process handles;
        # no ambient service or user session is stopped.
        if($standard -and $standard.HasExited){$standard.Dispose();$standard=$null}
        foreach($obj in @($bootTask,$bootFolder,$bootSvc)){
            if($obj -and [Runtime.InteropServices.Marshal]::IsComObject($obj)){
                try{[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($obj)}catch{}
            }
        }
        $bootTask=$null;$bootFolder=$null;$bootSvc=$null
        [GC]::Collect();[GC]::WaitForPendingFinalizers();[GC]::Collect()
        $actualAccount=Get-LocalUser -SID ([Security.Principal.SecurityIdentifier]::new($sid))
        Assert ($userName -cmatch '^aic[0-9a-f]{12}$' -and $sid -cmatch '^S-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+$' -and $actualAccount.Name -eq $userName -and $actualAccount.SID.Value -eq $sid) 'profile cleanup bound to original synthetic account'
        $profilesKey='HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'
        $profileRoot=[Environment]::ExpandEnvironmentVariables((Get-ItemProperty -LiteralPath $profilesKey -Name ProfilesDirectory).ProfilesDirectory)
        $expectedProfile=[IO.Path]::GetFullPath((Join-Path $profileRoot $userName))
        $hivePath='Registry::HKEY_USERS\'+$sid
        $classesPath=$hivePath+'_Classes'
        # Allow a bounded normal unload, not manual registry unload or force.
        # This is a single causal diagnostic; retention remains a test failure.
        $deadline=[DateTime]::UtcNow.AddSeconds(45)
        do {
            $profile=Get-CimInstance Win32_UserProfile -Filter "SID='$sid'"
            if($profile){
                if($profile.SID -ne $sid -or $profile.Special -or [IO.Path]::GetFullPath($profile.LocalPath) -ine $expectedProfile){throw 'Refusing nonfixture, noncanonical or special profile'}
            }
            $hivePresent=Test-Path -LiteralPath $hivePath
            $classesPresent=Test-Path -LiteralPath $classesPath
            if(-not $hivePresent -and -not $classesPresent -and -not $profile.Loaded){break}
            Start-Sleep -Seconds 1
        }while([DateTime]::UtcNow -lt $deadline)
        Show-ProfileState 'after normal bounded unload wait'
        # Remove only exact validated unloaded CIM fixture. A sharing lock
        # or any retained registry hive is not bypassed or forced.
        if($profile -and -not $profile.Loaded -and -not $hivePresent -and -not $classesPresent){
            if((Test-Path -LiteralPath $expectedProfile) -and ((Get-Item -LiteralPath $expectedProfile -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Refusing reparse fixture profile'}
            try{$profile|Remove-CimInstance -ErrorAction Stop}
            catch{$cleanupFailures.Add('normal exact synthetic CIM profile deletion failed')}
        }
        Show-ProfileState 'after optional normal exact unloaded CIM removal'
        Remove-LocalUser -SID ([Security.Principal.SecurityIdentifier]::new($sid)) -ErrorAction SilentlyContinue
        if (Get-LocalUser -SID ([Security.Principal.SecurityIdentifier]::new($sid)) -ErrorAction SilentlyContinue) {
            $cleanupFailures.Add('synthetic account retained')
        } else { Write-Output 'PASS disposable synthetic account removed' }
        if ((Get-CimInstance Win32_UserProfile -Filter "SID='$sid'") -or (Test-Path -LiteralPath $hivePath) -or (Test-Path -LiteralPath $classesPath) -or (Test-Path -LiteralPath (Join-Path $profilesKey $sid)) -or (Test-Path -LiteralPath $expectedProfile)) {
            $cleanupFailures.Add('synthetic profile, exact hive or profile path retained')
        } else { Write-Output 'PASS disposable synthetic profile, exact hives and profile path removed' }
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
