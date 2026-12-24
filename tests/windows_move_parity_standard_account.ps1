param([Parameter(Mandatory=$true)][string]$Agent,[Parameter(Mandatory=$true)][string]$Baseline)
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
    Copy-Item -LiteralPath (Resolve-Path -LiteralPath $Baseline).Path -Destination (Join-Path $fixture 'baseline.exe')
    New-Item -ItemType Directory -Path (Join-Path $fixture 'Allowed') | Out-Null
    [IO.File]::WriteAllText((Join-Path $fixture 'Allowed\fixture.txt'),"SYNTHETIC WINDOWS FOREGROUND")
    [IO.File]::WriteAllText((Join-Path $fixture 'outside.txt'),"OUTSIDE SENTINEL")
    $python = (Get-Command python).Source
    $mockScript = (Resolve-Path -LiteralPath 'tests/windows_move_parity_mock_wire.py').Path
    $mock = Start-Process -FilePath $python -ArgumentList @(('"{0}"' -f $mockScript), ('"{0}"' -f $mockDir), ('"{0}"' -f $fixture)) -PassThru -RedirectStandardOutput (Join-Path $mockDir 'server.out') -RedirectStandardError (Join-Path $mockDir 'server.err')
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
    $oracle = (Resolve-Path -LiteralPath 'tests/windows_move_parity_reference.mjs').Path
    $body = @'
$ErrorActionPreference = 'Stop'
$base = '__FIXTURE__'
$origin = '__ORIGIN__'
$expectedSid = '__SID__'
$node='__NODE__'
$upstream='__UPSTREAM__'
$oracle='__ORACLE__'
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
    try {
        $out = & $agent @argv 2>&1 | ForEach-Object {
            $line = $_.ToString()
            Add-Content -LiteralPath $report -Value ("AGENT " + ($line -replace '[A-Za-z0-9_-]{40,}','[redacted]'))
            $line
        } | Out-String
        return @{Code=$LASTEXITCODE;Text=$out}
    }
    finally { $ErrorActionPreference = $old }
}
function Require-Private([string]$path) {
    # Windows PowerShell's Security module may be unavailable in a fresh
    # profile. Query the actual object ACL through native .NET Framework
    # filesystem ACL APIs instead; owner/protection/exact ACE checks unchanged.
    if ([IO.Directory]::Exists($path)) { $acl = [IO.Directory]::GetAccessControl($path) }
    else { $acl = [IO.File]::GetAccessControl($path) }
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
# Native file and directory identity, no path mutation.
$native=@"
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public static class SyntheticMoveIdentity {
 [StructLayout(LayoutKind.Sequential)] struct Info {
   public uint Attr; public System.Runtime.InteropServices.ComTypes.FILETIME Created,Access,Write;
   public uint Volume, SizeHi, SizeLo, Links, IndexHi, IndexLo;
 }
 [DllImport("kernel32.dll", SetLastError=true)] static extern bool GetFileInformationByHandle(SafeFileHandle h,out Info data);
 [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode, ExactSpelling=true)] static extern SafeFileHandle CreateFileW(string path,uint access,uint share,IntPtr security,uint disposition,uint flags,IntPtr template);
 public static string Id(string path) {
   using(var h=CreateFileW(path,0,7,IntPtr.Zero,3,0x02000000,IntPtr.Zero)) {
     if(h.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
     Info data; if(!GetFileInformationByHandle(h,out data)) throw new Win32Exception(Marshal.GetLastWin32Error());
     return data.Volume.ToString("X8")+":"+data.IndexHi.ToString("X8")+data.IndexLo.ToString("X8");
   }
 }
}
"@
Add-Type -TypeDefinition $native
function Snapshot([string]$path) {
    $acl=if([IO.Directory]::Exists($path)){[IO.Directory]::GetAccessControl($path)}else{[IO.File]::GetAccessControl($path)}
    $sections=[Security.AccessControl.AccessControlSections]::Owner -bor [Security.AccessControl.AccessControlSections]::Group -bor [Security.AccessControl.AccessControlSections]::Access
    return @{Id=[SyntheticMoveIdentity]::Id($path);Acl=$acl.GetSecurityDescriptorSddlForm($sections)}
}
function Same-Object([string]$path,$snap,[string]$label) {
    $actual=Snapshot $path
    Check ($actual.Id -ceq $snap.Id -and $actual.Acl -ceq $snap.Acl) ($label+' same actual NTFS file ID and owner/group/DACL')
}
function Set-Deny([string]$path,[string]$right) {
    & icacls.exe $path /deny ("*"+$expectedSid+":("+$right+")") | Out-Null
    Check ($LASTEXITCODE -eq 0) ('synthetic ACL deny '+$right)
}
function Remove-Deny([string]$path) {
    & icacls.exe $path /remove:d ("*"+$expectedSid) | Out-Null
    Check ($LASTEXITCODE -eq 0) 'restore synthetic ACL deny'
}
function Run-Locked([string]$exe,[string[]]$argv,[string]$source,[string]$dest,[string]$marker,[string]$label) {
    $outPath=Join-Path $base ($label+'.out')
    $errPath=Join-Path $base ($label+'.err')
    $held=[IO.File]::Open($source,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    $child=$null
    try {
        $child=Start-Process -FilePath $exe -ArgumentList $argv -WorkingDirectory $base -PassThru -RedirectStandardOutput $outPath -RedirectStandardError $errPath
        $null=$child.Handle
        $deadline=[DateTime]::UtcNow.AddSeconds(35)
        while(-not [IO.File]::Exists($marker)){
            if($child.HasExited -or [DateTime]::UtcNow -ge $deadline){
                foreach($log in @($outPath,$errPath)){if(Test-Path -LiteralPath $log){Add-Content -LiteralPath $report -Value ((Get-Content -LiteralPath $log -Raw) -replace '[A-Za-z0-9_-]{40,}','[redacted]')}}
                throw "$label did not reach synthetic share lock marker"
            }
            Start-Sleep -Milliseconds 20
        }
        Start-Sleep -Milliseconds 500
        Check ([IO.File]::Exists($source) -and -not [IO.File]::Exists($dest)) ($label+' source still held and destination absent before controlled release')
    } finally {
        $held.Dispose()
        if($child){
            if(-not $child.WaitForExit(20000)){
                Stop-Process -Id $child.Id -Force -ErrorAction SilentlyContinue
                [void]$child.WaitForExit(5000)
                throw "$label owned child deadline"
            }
        }
    }
    $out=Get-Content -LiteralPath $outPath -Raw
    $err=Get-Content -LiteralPath $errPath -Raw
    Add-Content -LiteralPath $report -Value ($label+' '+(($out+"`n"+$err) -replace '[A-Za-z0-9_-]{40,}','[redacted]'))
    Check ($child.ExitCode -eq 0) ($label+' actual synthetic process completed')
}
try {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    Check ($identity.User.Value -eq $expectedSid -and -not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) 'actual fresh local standard account token'
    [IO.Directory]::CreateDirectory((Join-Path $allowed 'Moved')) | Out-Null
    $snap=@{}
    foreach($kind in @('original','native')){
        foreach($name in @('file','locked')){
            $p=Join-Path $allowed ($kind+'-'+$name+'.txt')
            [IO.File]::WriteAllText($p,($kind+'-'+$name))
            $snap[$kind+'-'+$name]=Snapshot $p
        }
        $d=Join-Path $allowed ($kind+'-dir')
        [IO.Directory]::CreateDirectory($d) | Out-Null
        [IO.File]::WriteAllText((Join-Path $d 'child.txt'),($kind+'-child'))
        $snap[$kind+'-dir']=Snapshot $d
        $snap[$kind+'-child']=Snapshot (Join-Path $d 'child.txt')
    }
    foreach($name in @('native-clobber-source','native-clobber-dest','native-outside-source','native-readonly')){
        $p=Join-Path $allowed ($name+'.txt')
        [IO.File]::WriteAllText($p,$name)
        $snap[$name]=Snapshot $p
    }

    # Exact tenth Executor direct oracle and identical candidate fixture types.
    $baseline=Join-Path $base 'baseline.exe'
    foreach($kind in @('base','native')){
        foreach($name in @('hard','readonly-attr','denied-read')){
            $p=Join-Path $allowed ($kind+'-'+$name+'.txt')
            [IO.File]::WriteAllText($p,$kind+'-'+$name)
            if($name -eq 'hard'){
                $alias=Join-Path $allowed ($kind+'-hard-alias.txt')
                New-Item -ItemType HardLink -Path $alias -Target $p | Out-Null
            }
            if($name -eq 'readonly-attr'){[IO.File]::SetAttributes($p,[IO.FileAttributes]::ReadOnly)}
            if($name -eq 'denied-read'){
                Set-Deny $p 'RD'
                $dataDenied=$false
                try {[void][IO.File]::ReadAllText($p)} catch {$dataDenied=$true}
                Check $dataDenied 'actual file data denied; metadata/delete test is distinct'
            }
            $snap[$kind+'-'+$name]=Snapshot $p
        }
    }
    $cases=@(
      @{name='move_file';args=@{source='base-hard.txt';destination='Moved/base-hard.txt'}},
      @{name='move_file';args=@{source='base-readonly-attr.txt';destination='Moved/base-readonly-attr.txt'}},
      @{name='move_file';args=@{source='base-denied-read.txt';destination='Moved/base-denied-read.txt'}}
    )
    $json=ConvertTo-Json -InputObject $cases -Depth 6 -Compress
    $raw=$json | & $baseline $allowed '--allow-write'
    Check ($LASTEXITCODE -eq 0) 'exact tenth baseline executable'
    $baselineText=($raw -join '').Trim()
    Check ($baselineText.Length -le 16384 -and $baselineText.StartsWith('[') -and $baselineText.EndsWith(']')) 'exact baseline bounded JSON array envelope'
    $parsed=ConvertFrom-Json -InputObject $baselineText
    if($parsed -is [array]){$baselineResults=$parsed}else{$baselineResults=@($parsed)}
    # Windows PowerShell 5 may preserve a JSON array as one pipeline value.
    # Unwrap only a single array layer, never relax the exact cardinality.
    if($baselineResults.Count -eq 1 -and $baselineResults[0] -is [array]){$baselineResults=$baselineResults[0]}
    Add-Content -LiteralPath $report -Value ('BASELINE count='+$baselineResults.Count+' parsedType='+$parsed.GetType().FullName)
    Check ($baselineResults.Count -eq 3) 'exact tenth baseline result count'
    foreach($entry in $baselineResults){
        Check ($entry -is [pscustomobject] -and $null -ne $entry.PSObject.Properties['content'] -and @($entry.content).Count -eq 1 -and $entry.content[0].text -is [string]) 'exact baseline response shape'
        $errProp=$entry.PSObject.Properties['isError']
        Check ($null -eq $errProp -or $errProp.Value -is [bool]) 'exact baseline isError type'
        Add-Content -LiteralPath $report -Value ('BASELINE status isError='+[bool]$entry.isError)
    }
    $baselineMap=@{hard=[bool]$baselineResults[0].isError;readonly=[bool]$baselineResults[1].isError;deniedread=[bool]$baselineResults[2].isError}
    Check (-not $baselineMap.hard -and -not $baselineMap.deniedread) 'exact tenth supports ordinary hardlink and data-denied but DELETE allowed'
    $baselineMap|ConvertTo-Json -Compress|Set-Content -LiteralPath (Join-Path $base 'baseline-moves.json') -Encoding UTF8
    Add-Content -LiteralPath $report -Value ('BASELINE '+($baselineMap|ConvertTo-Json -Compress))
    $index=0
    foreach($name in @('hard','readonly-attr','denied-read')){
        $original=Join-Path $allowed ('base-'+$name+'.txt')
        $moved=Join-Path $allowed ('Moved\base-'+$name+'.txt')
        if($baselineResults[$index].isError){$actual=$original; Check (-not [IO.File]::Exists($moved)) 'baseline refused destination absent'}
        else{$actual=$moved;Check (-not [IO.File]::Exists($original)) 'baseline moved source absent'}
        Same-Object $actual $snap['base-'+$name] ('baseline '+$name)
        if($name -eq 'denied-read'){Remove-Deny $actual}
        if($name -eq 'readonly-attr'){Check (([IO.File]::GetAttributes($actual) -band [IO.FileAttributes]::ReadOnly) -ne 0) 'baseline readonly attribute retained';[IO.File]::SetAttributes($actual,[IO.FileAttributes]::Normal)}
        Check ([IO.File]::ReadAllText($actual) -ceq ('base-'+$name)) ('baseline bytes '+$name)
        $index++
    }
    Same-Object (Join-Path $allowed 'base-hard-alias.txt') $snap['base-hard'] 'baseline retained hardlink alias'
    foreach($name in @('native-case','native-case-only','native-空 格','native-persistent')){
        $p=Join-Path $allowed ($name+'.txt')
        [IO.File]::WriteAllText($p,$name)
        $snap[$name]=Snapshot $p
    }
    $deniedDir=Join-Path $allowed 'Denied'
    [IO.Directory]::CreateDirectory($deniedDir)|Out-Null
    $deniedFile=Join-Path $deniedDir 'native-delete-denied.txt'
    [IO.File]::WriteAllText($deniedFile,'delete denied')
    Set-Deny $deniedDir 'DC'
    Set-Deny $deniedFile 'DE'
    $snap['delete-denied']=Snapshot $deniedFile
    Run-Locked $node @(('"{0}"' -f $oracle),('"{0}"' -f $upstream),('"{0}"' -f $base)) (Join-Path $allowed 'original-locked.txt') (Join-Path $allowed 'original-locked-new.txt') (Join-Path $base 'original-lock-start') 'original-move'
    Check (-not [IO.File]::Exists((Join-Path $allowed 'original-file.txt')) -and [IO.File]::ReadAllText((Join-Path $allowed 'Moved\original-file.txt')) -ceq 'original-file') 'actual original file move bytes and source absence'
    Same-Object (Join-Path $allowed 'Moved\original-file.txt') $snap['original-file'] 'original file'
    Check (-not [IO.Directory]::Exists((Join-Path $allowed 'original-dir')) -and [IO.File]::ReadAllText((Join-Path $allowed 'original-dir-new\child.txt')) -ceq 'original-child') 'actual original nonempty directory move'
    Same-Object (Join-Path $allowed 'original-dir-new') $snap['original-dir'] 'original directory'
    Same-Object (Join-Path $allowed 'original-dir-new\child.txt') $snap['original-child'] 'original nested file'
    Check (-not [IO.File]::Exists((Join-Path $allowed 'original-locked.txt')) -and [IO.File]::ReadAllText((Join-Path $allowed 'original-locked-new.txt')) -ceq 'original-locked') 'actual original transient sharing move bytes'
    Same-Object (Join-Path $allowed 'original-locked-new.txt') $snap['original-locked'] 'original briefly held file'
    Add-Content -LiteralPath $report -Value 'STAGE logout absent state'
    $result = Invoke-Agent @('logout',$origin,$allowed,'--state-dir',$absent)
    Check ($result.Code -ne 0 -and -not (Test-Path -LiteralPath $absent)) 'logout absent state fails without creating state'
    Add-Content -LiteralPath $report -Value 'STAGE overlap'
    $result = Invoke-Agent @($origin,$allowed,'synthetic-windows-foreground','--state-dir',$forbidden)
    Verify-Result $result $false 'must not overlap' 'actual agent refuses overlapping state/capability before create'
    Check (-not (Test-Path -LiteralPath $forbidden)) 'overlap did not create state'
    Add-Content -LiteralPath $report -Value 'STAGE initial pairing'
    $persistent=[IO.File]::Open((Join-Path $allowed 'native-persistent.txt'),[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try {
    Run-Locked $agent @($origin,('"{0}"' -f $allowed),'synthetic-windows-foreground','--state-dir',('"{0}"' -f $state),'--allow-write') (Join-Path $allowed 'native-locked.txt') (Join-Path $allowed 'native-locked-new.txt') (Join-Path $base 'native-lock-start') 'native-move'
    } finally { $persistent.Dispose() }
    Check (-not [IO.File]::Exists((Join-Path $allowed 'native-file.txt')) -and [IO.File]::ReadAllText((Join-Path $allowed 'Moved\native-file.txt')) -ceq 'native-file') 'actual native ordinary file move'
    Same-Object (Join-Path $allowed 'Moved\native-file.txt') $snap['native-file'] 'native file'
    Check (-not [IO.Directory]::Exists((Join-Path $allowed 'native-dir')) -and [IO.File]::ReadAllText((Join-Path $allowed 'native-dir-new\child.txt')) -ceq 'native-child') 'actual native nonempty directory move'
    Same-Object (Join-Path $allowed 'native-dir-new') $snap['native-dir'] 'native directory'
    Same-Object (Join-Path $allowed 'native-dir-new\child.txt') $snap['native-child'] 'native nested file'
    $evidence=Get-Content -LiteralPath (Join-Path $base 'native-transient-result.json') -Raw | ConvertFrom-Json
    Add-Content -LiteralPath $report -Value ('OBSERVATION native locked move '+($evidence|ConvertTo-Json -Compress))

    Check (-not $evidence.isError -and $evidence.elapsed_ms -ge 300 -and $evidence.elapsed_ms -lt 6000) 'candidate actual bounded transient lock recovery'
    Check (-not [IO.File]::Exists((Join-Path $allowed 'native-locked.txt')) -and [IO.File]::ReadAllText((Join-Path $allowed 'native-locked-new.txt')) -ceq 'native-locked') 'native successful transient move bytes'
    Same-Object (Join-Path $allowed 'native-locked-new.txt') $snap['native-locked'] 'native moved briefly held file'
    foreach($name in @('hard','readonly-attr','denied-read')){
        $original=Join-Path $allowed ('native-'+$name+'.txt')
        $moved=Join-Path $allowed ('Moved\native-'+$name+'.txt')
        $key=if($name -eq 'readonly-attr'){'readonly'}elseif($name -eq 'denied-read'){'deniedread'}else{'hard'}
        if($baselineMap[$key]){$actual=$original;Check (-not [IO.File]::Exists($moved)) 'candidate matching refusal'}
        else{$actual=$moved;Check (-not [IO.File]::Exists($original)) 'candidate matching move'}
        Same-Object $actual $snap['native-'+$name] ('candidate '+$name)
        if($name -eq 'denied-read'){Remove-Deny $actual}
        if($name -eq 'readonly-attr'){Check (([IO.File]::GetAttributes($actual) -band [IO.FileAttributes]::ReadOnly) -ne 0) 'candidate readonly attribute retained';[IO.File]::SetAttributes($actual,[IO.FileAttributes]::Normal)}
        Check ([IO.File]::ReadAllText($actual) -ceq ('native-'+$name)) ('candidate bytes '+$name)
    }
    Same-Object (Join-Path $allowed 'native-hard-alias.txt') $snap['native-hard'] 'candidate hardlink alias retained'
    foreach($pair in @(@('native-case','native-case-new.txt'),@('native-空 格','Moved\native-空 格-new.txt'))){
        $p=Join-Path $allowed $pair[1]
        Check ([IO.File]::ReadAllText($p) -ceq $pair[0]) ('candidate ordinary bytes '+$pair[0])
        Same-Object $p $snap[$pair[0]] ('candidate '+$pair[0])
    }
    foreach($name in @('native-case-only','native-persistent')){
        $p=Join-Path $allowed ($name+'.txt')
        Check ([IO.File]::ReadAllText($p) -ceq $name) ('candidate denied source '+$name)
        Same-Object $p $snap[$name] ('candidate denied '+$name)
    }
    Check (-not [IO.File]::Exists((Join-Path $allowed 'native-persistent-new.txt'))) 'persistent target absent'
    Same-Object $deniedFile $snap['delete-denied'] 'candidate ACL denied source unchanged'
    Check (-not [IO.File]::Exists((Join-Path $allowed 'Moved\native-delete-denied.txt'))) 'ACL denied destination absent'
    Remove-Deny $deniedFile
    Remove-Deny $deniedDir
    Check ([IO.File]::ReadAllText($deniedFile) -ceq 'delete denied') 'ACL denied bytes unchanged'
    foreach($name in @('native-clobber-source','native-clobber-dest','native-outside-source')){
        $p=Join-Path $allowed ($name+'.txt')
        Check ([IO.File]::ReadAllText($p) -ceq $name) ('native refused move left bytes '+$name)
        Same-Object $p $snap[$name] $name
    }
    Check ([IO.File]::ReadAllText((Join-Path $base 'outside.txt')) -ceq 'OUTSIDE SENTINEL') 'outside sentinel unchanged'
    Check (Test-Path -LiteralPath (Join-Path $state 'credential.json')) 'actual local credential persisted'
    Check (Test-Path -LiteralPath (Join-Path $state 'tool-history.jsonl')) 'actual local history persisted'
    Require-Private $state
    Require-Private (Join-Path $state 'credential.json')
    Require-Private (Join-Path $state 'tool-history.jsonl')
    Add-Content -LiteralPath $report -Value 'STAGE reconnect'
    $result = Invoke-Agent @($origin,$allowed,'synthetic-windows-foreground','--state-dir',$state)
    Verify-Result $result $true 'Device ready' 'actual agent reopened persisted state and reconnected to mock WSS'
    Check (-not $result.Text.Contains('Pairing code:')) 'reconnect did not pair again'
    Check ([IO.File]::ReadAllText((Join-Path $allowed 'native-readonly.txt')) -ceq 'native-readonly' -and -not [IO.File]::Exists((Join-Path $allowed 'native-readonly-new.txt'))) 'read-only source and destination unchanged'
    Same-Object (Join-Path $allowed 'native-readonly.txt') $snap['native-readonly'] 'read-only refused source'
    Add-Content -LiteralPath $report -Value 'STAGE mismatched logout receipt'
    $result = Invoke-Agent @('logout',$origin,$allowed,'--state-dir',$state)
    Verify-Result $result $false 'remote logout receipt mismatch' 'mismatched mock receipt rejected'
    Check (Test-Path -LiteralPath (Join-Path $state 'credential.json')) 'mismatch retained actual local credential'
    Add-Content -LiteralPath $report -Value 'STAGE matching logout receipt'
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
    $body = $body.Replace('__FIXTURE__',$fixture).Replace('__ORIGIN__',$ready.origin).Replace('__SID__',$sid).Replace('__NODE__',$node).Replace('__UPSTREAM__',$upstream).Replace('__ORACLE__',$oracle)
    # CreateProcessWithLogonW has a small command-line bound. Use a short
    # -File invocation, not an oversized encoded command. No policy bypass.
    $scriptPath = Join-Path $fixture 'standard-test.ps1'
    [IO.File]::WriteAllText($scriptPath,$body,[Text.UTF8Encoding]::new($true))
    $standard = Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Credential $cred -LoadUserProfile -WorkingDirectory $fixture -ArgumentList @('-NoProfile','-NonInteractive','-File',('"{0}"' -f $scriptPath)) -PassThru
    $null=$standard.Handle
    Write-Output 'OBSERVATION normal standard-account logon process started'
    $deadline = [DateTime]::UtcNow.AddSeconds(100)
    while (-not $standard.WaitForExit(3000)) {
        Show-Evidence
        if ([DateTime]::UtcNow -ge $deadline) { throw 'standard-user synthetic agent test timed out' }
    }
    Show-Evidence
    if ($null -eq $standard.ExitCode -or $standard.ExitCode -ne 0) { throw 'standard-user actual foreground agent assertions failed' }
    $counts = Get-Content -LiteralPath (Join-Path $mockDir 'stats.json') -Raw | ConvertFrom-Json
    Assert ($counts.start -eq 1 -and $counts.poll -eq 1 -and $counts.ws -eq 2 -and $counts.read -eq 2 -and $counts.escape -eq 2 -and $counts.usage -eq 2 -and $counts.shutdown -eq 2 -and $counts.revoke -eq 2 -and $counts.errors -eq 0 -and $counts.metadata -eq 4 -and $counts.move_normal -eq 2 -and $counts.move_transient -eq 1 -and $counts.move_denied -eq 3 -and $counts.move_extra -eq 9) 'loopback MOCK TLS wire counts: one pair, two ready/read/escape/history/shutdown, two revoke receipts, four metadata checks, two ordinary moves, controlled transient probe, three policy denials, no errors'
    Get-Content -LiteralPath (Join-Path $mockDir 'server.out')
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
foreach ($owned in @((Join-Path $base 'PrivateState'), (Join-Path $base 'AbsentState'), (Join-Path $base 'Allowed\Forbidden'))) {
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
