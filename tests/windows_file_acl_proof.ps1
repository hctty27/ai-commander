param([Parameter(Mandatory=$true)][string]$Agent)
$ErrorActionPreference = 'Stop'
if (-not $env:GITHUB_ACTIONS -or -not $env:RUNNER_TEMP) { throw 'CI runner required' }
$agentPath = (Resolve-Path -LiteralPath $Agent).Path
$nonce = [Guid]::NewGuid().ToString('N')
$fixture = Join-Path "$env:SystemDrive\" ("aic-file-acl-proof-" + $nonce)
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
    New-Item -ItemType Directory -Path (Join-Path $fixture 'Allowed') | Out-Null
    [IO.File]::WriteAllText((Join-Path $fixture 'Allowed\fixture.txt'),"SYNTHETIC WINDOWS FOREGROUND")
    [IO.File]::WriteAllText((Join-Path $fixture 'outside.txt'),"OUTSIDE SENTINEL")
    $python = (Get-Command python).Source
    $mockScript = (Resolve-Path -LiteralPath 'tests/windows_file_acl_mock_wire.py').Path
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
    $node = (Get-Command node).Source
    $upstream = (Resolve-Path -LiteralPath 'frozen-upstream').Path
    $oracle = (Resolve-Path -LiteralPath 'tests/windows_file_acl_reference.mjs').Path
    $body = @'
$ErrorActionPreference = 'Stop'
$base='__FIXTURE__'
$origin='__ORIGIN__'
$expectedSid='__SID__'
$node='__NODE__'
$upstream='__UPSTREAM__'
$oracle='__ORACLE__'
$agent=Join-Path $base 'agent.exe'
$allowed=Join-Path $base 'Allowed'
$state=Join-Path $base 'PrivateState'
$report=Join-Path $base 'standard-report.txt'
$env:AIC_TLS_CA=Join-Path $base 'synthetic-ca.pem'
$failed=$false
function Check([bool]$ok,[string]$label){if(-not $ok){throw $label};Add-Content -LiteralPath $report -Value ("PASS "+$label)}
function Say([string]$line){Add-Content -LiteralPath $report -Value $line}
function Invoke-Agent([string[]]$argv) {
    $old=$ErrorActionPreference;$ErrorActionPreference='Continue'
    try{
        $out=& $agent @argv 2>&1 | ForEach-Object { $line=$_.ToString(); Say ("AGENT "+($line -replace '[A-Za-z0-9_-]{40,}','[redacted]'));$line }|Out-String
        return @{Code=$LASTEXITCODE;Text=$out}
    }finally{$ErrorActionPreference=$old}
}
$win32=@"
using System;
using System.IO;
using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public static class SyntheticFileIdentity {
 [StructLayout(LayoutKind.Sequential)] struct Info {
   public uint Attr; public System.Runtime.InteropServices.ComTypes.FILETIME Created, Access, Write;
   public uint Volume, SizeHi, SizeLo, Links, IndexHi, IndexLo;
 }
 [DllImport("kernel32.dll", SetLastError=true)] static extern bool GetFileInformationByHandle(SafeFileHandle h,out Info data);
 [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)] static extern bool MoveFileEx(string src,string dest,uint flags);
 public static string Id(string path) {
   using(var f=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.ReadWrite|FileShare.Delete)) {
     Info data; if(!GetFileInformationByHandle(f.SafeFileHandle,out data)) throw new Win32Exception(Marshal.GetLastWin32Error());
     return data.Volume.ToString("X8")+":"+data.IndexHi.ToString("X8")+data.IndexLo.ToString("X8");
   }
 }
 public static void Replace(string src,string dest) {
   if(!MoveFileEx(src,dest,1|8)) throw new Win32Exception(Marshal.GetLastWin32Error());
 }
}
"@
Add-Type -TypeDefinition $win32
$sections=[Security.AccessControl.AccessControlSections]::Owner -bor [Security.AccessControl.AccessControlSections]::Group -bor [Security.AccessControl.AccessControlSections]::Access
function Acl([string]$p){return [IO.File]::GetAccessControl($p,$sections)}
function Sddl([string]$p){return (Acl $p).GetSecurityDescriptorSddlForm($sections)}
function New-Protected([string]$p,[string]$content) {
    [IO.File]::WriteAllText($p,$content,[Text.UTF8Encoding]::new($false))
    $before=Acl $p
    Check ($before.GetOwner([Security.Principal.SecurityIdentifier]).Value -eq $expectedSid) 'created file owner is actual standard account'
    $s=[IO.File]::GetAccessControl($p,[Security.AccessControl.AccessControlSections]::Access)
    $s.SetAccessRuleProtection($true,$false)
    foreach($rule in @($s.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))){$s.RemoveAccessRuleAll($rule)}
    $owner=[Security.Principal.SecurityIdentifier]::new($expectedSid)
    $s.SetAccessRule([Security.AccessControl.FileSystemAccessRule]::new($owner,'FullControl','Allow'))
    $s.SetAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new('S-1-5-18'),'FullControl','Allow'))
    [IO.File]::SetAccessControl($p,$s)
    $actual=Acl $p
    Check ($actual.AreAccessRulesProtected -and $actual.GetOwner([Security.Principal.SecurityIdentifier]).Value -eq $expectedSid) ('protected same-owner fixture '+[IO.Path]::GetFileName($p))
}
try {
    $id=[Security.Principal.WindowsIdentity]::GetCurrent();$p=[Security.Principal.WindowsPrincipal]::new($id)
    Check ($id.User.Value -eq $expectedSid -and -not $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) 'real standard account'
    $snap=@{}
    foreach($kind in @('original','native')){
        foreach($name in @('rewrite','append','edit')){
            $path=Join-Path $allowed ($kind+'-'+$name+'.txt')
            New-Protected $path ("before"+[char]10)
            $snap[$path]=@{Dacl=(Sddl $path);FileId=[SyntheticFileIdentity]::Id($path)}
        }
    }
    $old=$ErrorActionPreference;$ErrorActionPreference='Continue'
    try { $out=& $node $oracle $upstream $allowed 2>&1|Out-String;$code=$LASTEXITCODE }
    finally{$ErrorActionPreference=$old}
    Say ("ORIGINAL "+$out)
    Check ($code -eq 0) 'actual frozen upstream handler succeeded'
    foreach($name in @('rewrite','append','edit')){
        $path=Join-Path $allowed ('original-'+$name+'.txt')
        Check ((Sddl $path) -ceq $snap[$path].Dacl) ('actual original retains exact owner/group/DACL '+$name)
        Check ([SyntheticFileIdentity]::Id($path) -ceq $snap[$path].FileId) ('actual original retains file identity '+$name)
    }
    $r=Invoke-Agent @($origin,$allowed,'synthetic-windows-foreground','--state-dir',$state,'--allow-write')
    Check ($r.Code -eq 0 -and $r.Text.Contains('Device ready')) 'actual baseline Rust agent paired, performed text tools, exited'
    foreach($name in @('rewrite','append','edit')){
        $orig=Join-Path $allowed ('original-'+$name+'.txt');$path=Join-Path $allowed ('native-'+$name+'.txt')
        Check ([Convert]::ToBase64String([IO.File]::ReadAllBytes($orig)) -ceq [Convert]::ToBase64String([IO.File]::ReadAllBytes($path))) ('native versus frozen original exact resulting bytes '+$name)
        $sameAcl=(Sddl $path) -ceq $snap[$path].Dacl
        $sameId=[SyntheticFileIdentity]::Id($path) -ceq $snap[$path].FileId
        Say ('OBSERVATION baseline native '+$name+' same owner/group/DACL='+$sameAcl+' same file identity='+$sameId+' protected='+ (Acl $path).AreAccessRulesProtected)
    }
    $data=Get-Content -LiteralPath (Join-Path $allowed 'original-dir-info.json') -Raw
    Say ('OBSERVATION exact frozen original directory info '+$data)
    # Native API feasibility only: synthetic owner protects empty stage before
    # writing content; checks exact original descriptor; atomic same-volume move.
    $dest=Join-Path $allowed 'proof-target.txt';$temp=Join-Path $allowed 'proof-stage.tmp'
    New-Protected $dest 'old'
    $beforeAcl=Sddl $dest;$beforeId=[SyntheticFileIdentity]::Id($dest)
    [IO.File]::WriteAllText($temp,'')
    Check ((Acl $temp).GetOwner([Security.Principal.SecurityIdentifier]).Value -eq $expectedSid) 'staged file is same owner'
    $access=[Security.AccessControl.AccessControlSections]::Access
    $sourceAcl=[IO.File]::GetAccessControl($dest,$access)
    $stageAcl=[IO.File]::GetAccessControl($temp,$access)
    $stageAcl.SetSecurityDescriptorSddlForm($sourceAcl.GetSecurityDescriptorSddlForm($access),$access)
    [IO.File]::SetAccessControl($temp,$stageAcl)
    Check ((Sddl $temp) -ceq $beforeAcl) 'native same-owner DACL applied exactly before stage contents'
    [IO.File]::WriteAllText($temp,'replacement')
    $stageId=[SyntheticFileIdentity]::Id($temp)
    [SyntheticFileIdentity]::Replace($temp,$dest)
    Check ((Sddl $dest) -ceq $beforeAcl -and [IO.File]::ReadAllText($dest) -ceq 'replacement') 'native same-volume replace retains exact original descriptor'
    Check ([SyntheticFileIdentity]::Id($dest) -ceq $stageId -and $stageId -cne $beforeId -and -not (Test-Path -LiteralPath $temp)) 'native replacement identity precisely stage, no leftovers'
} catch {Say ("FAIL "+($_.Exception.Message -replace '[A-Za-z0-9_-]{40,}','[redacted]'));$failed=$true}
finally {
    foreach($owned in @($state,$allowed)){
        if(Test-Path -LiteralPath $owned){try{Remove-Item -LiteralPath $owned -Recurse -Force -ErrorAction Stop}catch{Say 'FAIL standard owner fixture cleanup';$failed=$true}}
    }
}
if($failed){exit 1}
exit 0
'@
    $body = $body.Replace('__FIXTURE__',$fixture).Replace('__ORIGIN__',$ready.origin).Replace('__SID__',$sid).Replace('__NODE__',$node).Replace('__UPSTREAM__',$upstream).Replace('__ORACLE__',$oracle)
    # CreateProcessWithLogonW has a small command-line bound. Use a short
    # -File invocation, not an oversized encoded command. No policy bypass.
    $scriptPath = Join-Path $fixture 'standard-test.ps1'
    [IO.File]::WriteAllText($scriptPath,$body,[Text.UTF8Encoding]::new($true))
    $standard = Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Credential $cred -LoadUserProfile -WorkingDirectory $fixture -ArgumentList @('-NoProfile','-NonInteractive','-File',('"{0}"' -f $scriptPath)) -PassThru
    $null=$standard.Handle
    Write-Output 'OBSERVATION normal standard-account logon process started'
    $deadline = [DateTime]::UtcNow.AddSeconds(110)
    while (-not $standard.WaitForExit(3000)) {
        Show-Evidence
        if ([DateTime]::UtcNow -ge $deadline) { throw 'standard-user synthetic agent test timed out' }
    }
    Show-Evidence
    if ($standard.ExitCode -ne 0) { throw 'standard-user actual foreground agent assertions failed' }
    $counts = Get-Content -LiteralPath (Join-Path $mockDir 'stats.json') -Raw | ConvertFrom-Json
    Assert ($counts.start -eq 1 -and $counts.poll -eq 1 -and $counts.ws -eq 1 -and $counts.read -eq 1 -and $counts.escape -eq 1 -and $counts.write -eq 2 -and $counts.edit -eq 1 -and $counts.usage -eq 1 -and $counts.shutdown -eq 1 -and $counts.errors -eq 0) 'native mock exact text tool counts'
    Get-Content -LiteralPath (Join-Path $mockDir 'native-dir-info.txt') | ForEach-Object { Write-Output ('NATIVE DIR INFO '+$_) }
    Write-Output 'This was a synthetic mock-wire lifecycle, not the real Linux relay or real service registration.'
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
foreach ($owned in @((Join-Path $base 'PrivateState'), (Join-Path $base 'Allowed'))) {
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
                } elseif ($ownerCleanup.ExitCode -ne 0) { $cleanupFailures.Add('standard-owner cleanup failed') }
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
