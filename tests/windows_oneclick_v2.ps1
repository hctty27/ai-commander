param([Parameter(Mandatory=$true)][string]$Agent)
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
    $python = (Get-Command python).Source
    # Use exactly the already-working hosted Python chosen for the mock,
    # not another guessed executable location or ambient standard-user PATH.
    if($python -notmatch '^[A-Za-z]:\\hostedtoolcache\\windows\\Python\\[^\\]+\\x64\\python\.exe$' -or ((Get-Item -LiteralPath $python -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'expected actual protected hosted Python executable'}
    $pythonPin=(Get-FileHash -LiteralPath $python -Algorithm SHA256).Hash.ToLowerInvariant()
    $adapterSource=(Resolve-Path -LiteralPath 'tests/windows_oneclick_v2_https_fetch.py').Path
    $adapterPath=Join-Path $fixture 'https-fetch.py'
    Copy-Item -LiteralPath $adapterSource -Destination $adapterPath
    $adapterPin=(Get-FileHash -LiteralPath $adapterSource -Algorithm SHA256).Hash.ToLowerInvariant()
    if((Get-FileHash -LiteralPath $adapterPath -Algorithm SHA256).Hash.ToLowerInvariant() -cne $adapterPin){throw 'fixture adapter copy mismatch'}
    $mockScript = (Resolve-Path -LiteralPath 'tests/windows_oneclick_v2_mock_wire.py').Path
    $installerScript=(Resolve-Path -LiteralPath 'scripts/install-remote-windows-persistent-v2.ps1').Path
    $helperScript=(Resolve-Path -LiteralPath 'scripts/windows-boot-task.ps1').Path
    $mockArgs = @(('"{0}"' -f $mockScript), ('"{0}"' -f $mockDir), ('"{0}"' -f $fixture), ('"{0}"' -f $agentPath), ('"{0}"' -f $installerScript), ('"{0}"' -f $helperScript))
    $mock = Start-Process -FilePath $python -ArgumentList $mockArgs -PassThru -RedirectStandardOutput (Join-Path $mockDir 'server.out') -RedirectStandardError (Join-Path $mockDir 'server.err')
    $readyPath = Join-Path $mockDir 'ready.json'
    for ($i=0; $i -lt 300 -and -not (Test-Path -LiteralPath $readyPath); $i++) {
        if ($mock.HasExited) { throw ('loopback mock failed before ready, exit code='+$mock.ExitCode) }
        Start-Sleep -Milliseconds 200
    }
    $ready = Get-Content -LiteralPath $readyPath -Raw | ConvertFrom-Json
    Copy-Item -LiteralPath $ready.ca -Destination (Join-Path $fixture 'synthetic-ca.pem')
    Copy-Item -LiteralPath $ready.wrong_ca -Destination (Join-Path $fixture 'synthetic-wrong-ca.pem')
    $caPin=(Get-FileHash -LiteralPath $ready.ca -Algorithm SHA256).Hash.ToLowerInvariant()
    $wrongCaPin=(Get-FileHash -LiteralPath $ready.wrong_ca -Algorithm SHA256).Hash.ToLowerInvariant()
    # Local synthetic script with no secret; use normal local-script policy.
    # Password never appears in commands, environment, logs, or on disk.
    $body = @'
$ErrorActionPreference = 'Stop'
$base = '__FIXTURE__'
$origin = '__ORIGIN__'
$originBase=$origin.TrimEnd('/')
$originUri=[Uri]$originBase
if($originUri.Scheme -cne 'https' -or $originUri.Host -cne '127.0.0.1' -or $originUri.Port -le 0 -or $originUri.AbsolutePath -cne '/' -or $originUri.UserInfo -or $originUri.Query -or $originUri.Fragment){throw 'fixture must use exact loopback HTTPS origin'}
$caPin='__CA_PIN__'
$wrongCaPin='__WRONG_CA_PIN__'
$python='__PYTHON__'
$pythonPin='__PYTHON_PIN__'
$adapterPin='__ADAPTER_PIN__'
$adapterPath=Join-Path $base 'https-fetch.py'
$expectedSid = '__SID__'
$agent = Join-Path $base 'bin\agent.exe'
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
$localHome=Join-Path $base 'native-temp'
$env:TEMP=$localHome;$env:TMP=$localHome;$env:LOCALAPPDATA=$localHome;$env:APPDATA=$localHome;$env:USERPROFILE=$localHome;$env:HOME=$localHome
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
# Local synthetic owner consent prompts and loopback-only HTTPS transport
# are fixture adapters. Actual installer package verification, native
# installation/upgrade and WSS device behavior remain real.
function Read-Host {
    param([string]$Prompt,[switch]$AsSecureString)
    if($AsSecureString -or $null -eq $global:AicOneclickFixtureAnswers -or $global:AicOneclickFixtureAnswers.Count -eq 0){throw 'unexpected prompt; no elevation or real account password allowed'}
    return $global:AicOneclickFixtureAnswers.Dequeue()
}
function Run-Installer([string]$Script,[hashtable]$Parameters,[string[]]$Answers,[bool]$Success,[string]$Expected) {
    $global:AicOneclickFixtureAnswers=[Collections.Generic.Queue[string]]::new()
    foreach($answer in $Answers){$global:AicOneclickFixtureAnswers.Enqueue($answer)}
    $caught=$null;$output=''
    try{$output=(& $Script @Parameters 6>&1|Out-String)}catch{$caught=$_.Exception.Message}
    finally{
        $remaining=$global:AicOneclickFixtureAnswers.Count
        $global:AicOneclickFixtureAnswers=$null
    }
    Add-Content -LiteralPath $report -Value ("INSTALLER "+(($output+' '+$caught) -replace '[A-Za-z0-9_-]{40,}','[redacted]'))
    if($remaining -ne 0 -or (($null -eq $caught) -ne $Success) -or -not(($output+' '+$caught).Contains($Expected))){
        throw ("unexpected installer result or consent sequence; expected "+$Expected)
    }
    return $output
}
function Digest([string]$path) {
    $stream=[IO.File]::OpenRead($path)
    try{
        $sha=[Security.Cryptography.SHA256]::Create()
        try{return [BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-','').ToLowerInvariant()}
        finally{$sha.Dispose()}
    }finally{$stream.Dispose()}
}
function Check-Private([string]$path,[int]$mask) {
    $raw=[Security.AccessControl.RawSecurityDescriptor]::new(([IO.File]::GetAccessControl($path)).GetSecurityDescriptorSddlForm($sections))
    Check ($raw.Owner.Value -eq $expectedSid -and ($raw.ControlFlags -band [Security.AccessControl.ControlFlags]::DiscretionaryAclProtected) -and $raw.DiscretionaryAcl.Count -eq 1) ('actual owner-only protected receipt '+[IO.Path]::GetFileName($path))
    $ace=$raw.DiscretionaryAcl[0]
    Check ($ace.AceType -eq [Security.AccessControl.AceType]::AccessAllowed -and $ace.AceFlags -eq [Security.AccessControl.AceFlags]::None -and $ace.SecurityIdentifier.Value -eq $expectedSid -and $ace.AccessMask -eq $mask) ('exact actual receipt owner ACE '+[IO.Path]::GetFileName($path))
}

# The exact test CA never enters any Windows certificate store. Use the
# exact hosted Python already used by this same test mock. A separate
# standard-library HTTPS process uses its explicit CA file and ordinary
# certificate and hostname verification.
# No certificate-validation callback, insecure flag, redirect, proxy or
# global trust/configuration is used. Scope the adapter to synthetic URLs.
function Invoke-FixtureHttps([string]$Uri,[string]$OutFile,[string]$Certificate) {
    if($Uri -cnotin @("$originBase/tls-probe","$originBase/packages/first.zip","$originBase/packages/next.zip")){
        throw 'fixture HTTPS adapter refuses any other endpoint'
    }
    # Python isolated mode ignores user/environment module paths and site
    # customization. Use only the already pinned actual executable/script.
    if((Digest $python) -cne $pythonPin -or (Digest $adapterPath) -cne $adapterPin){throw 'fixture Python or HTTPS adapter pin changed'}
    $arguments=@('-I','-S',$adapterPath,$originBase,$Uri,$Certificate,$OutFile)
    $quoted=@($arguments|ForEach-Object {if($_.Contains('"')){throw 'unexpected fixture argument quote'};'"'+$_+'"'})
    $log=Join-Path $localHome ('https-fetch-'+[Guid]::NewGuid().ToString('N'))
    $stdout=$log+'.out';$stderr=$log+'.err'
    $process=$null;$code=$null;$output='';$failure=''
    try{
        $process=Start-Process -FilePath $python -ArgumentList $quoted -WorkingDirectory $localHome -RedirectStandardOutput $stdout -RedirectStandardError $stderr -PassThru
        $null=$process.Handle
        if(-not $process.WaitForExit(35000)){
            $process.Kill();[void]$process.WaitForExit(5000);throw 'bounded synthetic HTTPS process timeout'
        }
        $process.WaitForExit()
        $code=$process.ExitCode
        $output=[IO.File]::ReadAllText($stdout).Trim()
        $failure=[IO.File]::ReadAllText($stderr).Trim()
        $reported=($output+' '+$failure).Trim() -replace '[A-Za-z0-9_-]{40,}','[redacted]'
        if($reported.Length -gt 500){$reported=$reported.Substring(0,500)+'[truncated]'}
        Add-Content -LiteralPath $report -Value ("FIXTURE HTTPS exit="+$code+' output='+$reported)
        return @{Code=$code;Output=$output;Error=$failure}
    }finally{
        if($process -and $process.HasExited){$process.Dispose()}
        foreach($file in @($stdout,$stderr)){if(Test-Path -LiteralPath $file){Remove-Item -LiteralPath $file -Force}}
    }
}
function AssertFixtureCAAbsent {
    $checkStore=[Security.Cryptography.X509Certificates.X509Store]::new('Root','CurrentUser')
    try{
        $checkStore.Open([Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly)
        Check ($checkStore.Certificates.Find([Security.Cryptography.X509Certificates.X509FindType]::FindByThumbprint,$cert.Thumbprint,$false).Count -eq 0) 'synthetic CA absent from effective ordinary account root trust store'
    }finally{$checkStore.Close()}
}

$cert=$null
try {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    Check ($identity.User.Value -eq $expectedSid -and -not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -and @($identity.Groups|Where-Object {$_.Value -eq 'S-1-5-32-544'}).Count -eq 0) 'actual fresh local standard account token'
    Check ((Get-Command Invoke-WebRequest).CommandType -eq 'Cmdlet') 'unmodified native PowerShell HTTPS downloader exists; synthetic per-request CA adapter used in this fixture only'
    $certFile=Join-Path $base 'synthetic-ca.pem'
    $wrongCertFile=Join-Path $base 'synthetic-wrong-ca.pem'
    Check ((Digest $certFile) -ceq $caPin -and (Digest $wrongCertFile) -ceq $wrongCaPin -and $caPin -cne $wrongCaPin) 'two independent generated CA files match exact parent fixture pins'
    $pem=[IO.File]::ReadAllText($certFile)
    $der=[Convert]::FromBase64String(($pem -replace '-----BEGIN CERTIFICATE-----|-----END CERTIFICATE-----|\s',''))
    $cert=[Security.Cryptography.X509Certificates.X509Certificate2]::new($der)
    AssertFixtureCAAbsent
    Check ([IO.File]::Exists($python) -and (Digest $python) -ceq $pythonPin -and (Digest $adapterPath) -ceq $adapterPin) 'actual ordinary account reads exact parent-hosted Python executable and pinned adapter'
    $version=(& $python -I -S -c 'import sys,ssl; print(sys.version.split()[0],ssl.OPENSSL_VERSION)'|Out-String)
    Check ($LASTEXITCODE -eq 0 -and $version -match 'OpenSSL') 'actual same hosted Python isolated standard-library TLS executable available'
    $probe=Join-Path $localHome 'tls-probe.json'
    Add-Content -LiteralPath $report -Value 'TLS STAGE wrong independent CA request, bounded 30 seconds; no HTTP expected'
    $r=Invoke-FixtureHttps "$originBase/tls-probe" $probe $wrongCertFile
    Check ($r.Code -eq 60 -and $r.Error.Contains('CERTIFICATE_VERIFY_FAILED') -and (-not(Test-Path -LiteralPath $probe) -or (Get-Item -LiteralPath $probe).Length -eq 0)) 'wrong independent CA rejected by actual TLS verification before any HTTP'
    if(Test-Path -LiteralPath $probe){Remove-Item -LiteralPath $probe -Force}
    Add-Content -LiteralPath $report -Value 'TLS STAGE exact scoped CA request, bounded 30 seconds'
    $r=Invoke-FixtureHttps "$originBase/tls-probe" $probe $certFile
    Check ($r.Code -eq 0 -and $r.Output -ceq '200' -and (([IO.File]::ReadAllText($probe)|ConvertFrom-Json).fixture -ceq 'AIC SYNTHETIC TLS PROBE')) 'actual loopback HTTPS with exact per-request CA and normal hostname verification'
    Remove-Item -LiteralPath $probe -Force
    # Define only after verifying the native built-in and the real HTTPS
    # transport. This adapter is inside this disposable test worker only.
    function Invoke-WebRequest {
        param([string]$Uri,[switch]$UseBasicParsing,[string]$OutFile,[int]$TimeoutSec,[int]$MaximumRedirection)
        if(-not $UseBasicParsing -or $TimeoutSec -ne 120 -or $MaximumRedirection -ne 5 -or $Uri -cnotin @("$originBase/packages/first.zip","$originBase/packages/next.zip")){throw 'unexpected fixture installer HTTPS request'}
        $full=[IO.Path]::GetFullPath($OutFile)
        $stage=[IO.Path]::GetDirectoryName($full)
        if([IO.Path]::GetDirectoryName($stage) -ine $localHome -or [IO.Path]::GetFileName($stage) -cnotmatch '^aic-download-[0-9a-f]{32}$' -or [IO.Path]::GetFileName($full) -cne 'package.zip' -or (Test-Path -LiteralPath $full) -or ((Get-Item -LiteralPath $stage -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'fixture HTTPS output outside exact installer staging'}
        $r=Invoke-FixtureHttps $Uri $full $certFile
        if($r.Code -ne 0 -or $r.Output -cne '200' -or -not [IO.File]::Exists($full)){throw 'actual scoped fixture HTTPS transfer failed'}
    }
    $utf8=[Text.UTF8Encoding]::new($false)
    $markers=@{first='PRIMARY';second='SECONDARY';third='THIRD';outside='OUTSIDE'}
    foreach($name in $markers.Keys){
        [IO.File]::WriteAllText((Join-Path (Join-Path $base $name) 'fixture.txt'),($markers[$name]+[char]32+'SENTINEL'+[char]10+'SECOND LINE'+[char]10),$utf8)
    }
    $mutable=Join-Path $second 'mutable.txt'
    [IO.File]::WriteAllText($mutable,'old',$utf8)
    $sections=[Security.AccessControl.AccessControlSections]::Access -bor [Security.AccessControl.AccessControlSections]::Owner -bor [Security.AccessControl.AccessControlSections]::Group
    $acl=[IO.File]::GetAccessControl($mutable)
    Check ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -eq $expectedSid) 'secondary source actually owned by standard user'
    $beforeAcl=$acl.GetSecurityDescriptorSddlForm($sections)
    $pins=Get-Content -LiteralPath (Join-Path $base 'fixture-pins.json') -Raw|ConvertFrom-Json
    Check ((Digest $agent) -ceq $pins.first.agent -and $pins.first.agent -cne $pins.next.agent) 'actual compiled artifact and synthetic later version have independent pins'
    $old=Join-Path $base 'installer-first.ps1'
    $new=Join-Path $base 'installer-next.ps1'
    $exact=Join-Path $base 'exact-future-candidate.ps1'
    $bad=Join-Path $base 'installer-bad-archive.ps1'
    $wrongHelper=Join-Path $base 'installer-wrong-helper.ps1'
    foreach($script in @($old,$new,$exact,$bad,$wrongHelper)){
        $tokens=$null;$errors=$null
        [System.Management.Automation.Language.Parser]::ParseFile($script,[ref]$tokens,[ref]$errors)|Out-Null
        Check ($errors.Count -eq 0) ('actual generated wrapper parses under ordinary PS5: '+[IO.Path]::GetFileName($script))
    }
    $deviceName='synthetic-local-policy-runtime'
    $null=Run-Installer $exact @{Prefix=$invalid;Root=$first;Name=$deviceName;InstallOnly=$true;AdditionalReadRoot=@($third)} @() $false 'does not support multiple authorized roots'
    Check (-not(Test-Path -LiteralPath $invalid)) 'immutable preview pin cannot enable new scope'
    $null=Run-Installer $old @{Prefix=$invalid;Root=$first;Name=$deviceName;InstallOnly=$true;AdditionalReadRoot=@($first)} @() $false 'distinct and nonoverlapping'
    Check (-not(Test-Path -LiteralPath $invalid)) 'overlapping local grant rejected before download/installation'
    $null=Run-Installer $old @{Prefix=$invalid;Root=$first;Name=$deviceName;InstallOnly=$true;AdditionalReadRoot=@($third)} @('CANCEL') $false 'Cancelled; nothing changed'
    Check (-not(Test-Path -LiteralPath $invalid)) 'cancelled explicit grant made no install'
    $null=Run-Installer $bad @{Prefix=$invalid;Root=$first;Name=$deviceName;InstallOnly=$true;AdditionalReadRoot=@($third)} @('INSTALL') $false 'Published package checksum mismatch'
    Check (-not(Test-Path -LiteralPath $invalid)) 'actual HTTPS downloaded archive rejected by independent pin'
    $null=Run-Installer $wrongHelper @{Prefix=$invalid;Root=$first;Name=$deviceName;AllowWrite=$true;AdditionalReadRoot=@($third);AdditionalWriteRoot=@($second);AllowCommand=@('echo allowed')} @('BOOT','INSTALL') $false 'Approved boot helper checksum mismatch'
    Check (-not(Test-Path -LiteralPath $invalid)) 'actual HTTPS helper pin refused before native install/elevation'
    $null=Run-Installer $old @{Prefix=$legacy;Root=$first;Name=$deviceName;InstallOnly=$true} @('INSTALL') $true 'Installed verified agent'
    $v1=Get-Content -LiteralPath (Join-Path $legacy 'launch.json') -Raw|ConvertFrom-Json
    Check ($v1.version -eq 1 -and -not $v1.PSObject.Properties['additional_roots'] -and -not $v1.allow_write) 'single root read-only without added grants retains v1 schema'
    $null=Run-Binary $agent @('uninstall','--prefix',$legacy)
    # Actual interactive selection order matches the existing real WSS
    # scope fixture: writable primary, writable second, read-only third.
    $out=Run-Installer $old @{Prefix=$prefix;Name=$deviceName;ForegroundOnly=$true} @($first,'WRITE','DIRECT','echo allowed','REVIEW','echo review','','WRITE',$second,'READ',$third,'','INSTALL') $true 'Device ready'
    Check ($out.Contains('Pairing code:')) 'actual one-click fresh foreground native pairing'
    $originalText=[IO.File]::ReadAllText($launch)
    $original=$originalText|ConvertFrom-Json
    Check ($original.version -eq 2 -and $original.name -ceq $deviceName -and $original.sha256 -ceq $pins.first.agent -and $original.root -ieq ('\\?\'+$first) -and $original.allow_write -eq $true -and $original.additional_roots.Count -eq 2 -and $original.additional_roots[0].path -ieq ('\\?\'+$second) -and $original.additional_roots[0].writable -eq $true -and $original.additional_roots[1].path -ieq ('\\?\'+$third) -and $original.additional_roots[1].writable -eq $false) 'ordered actual v2 launch receipt exactly matches local choices'
    Check ($original.commands.Count -eq 1 -and $original.commands[0] -ceq 'echo allowed' -and $original.review_commands.Count -eq 1 -and $original.review_commands[0] -ceq 'echo review') 'explicit exact local commands receipt'
    Check ((Digest $installed) -ceq $pins.first.agent -and (Test-Path -LiteralPath $credential)) 'actual installed artifact pinned and paired'
    Check-Private $launch 0x0013019f
    Check-Private $credential 0x0013019f
    $before=Digest $credential
    Check ($beforeAcl -ceq ([IO.File]::GetAccessControl($mutable).GetSecurityDescriptorSddlForm($sections)) -and [IO.File]::ReadAllText($mutable) -ceq 'old plus') 'actual secondary append retains exact owner/group/DACL'
    $null=Run-Installer $old @{Prefix=$prefix} @() $true 'already up to date'
    $null=Run-Installer $new @{Prefix=$prefix;AdditionalWriteRoot=@($outside)} @() $false 'Existing local authorization is retained'
    Check ([IO.File]::ReadAllText($launch) -ceq $originalText -and (Digest $credential) -ceq $before) 'same-version and attempted repeat scope widening retained exact receipt and credential'
    $null=Run-Installer $new @{Prefix=$prefix} @('CANCEL') $false 'Cancelled; nothing changed'
    Check ((Digest $installed) -ceq $pins.first.agent -and [IO.File]::ReadAllText($launch) -ceq $originalText -and (Digest $credential) -ceq $before) 'cancelled newer release retained actual old artifact and pair'
    $null=Run-Installer $new @{Prefix=$prefix} @('UPGRADE') $true 'Pairing and local policy retained'
    $expected=$originalText.Replace($pins.first.agent,$pins.next.agent)
    Check ((Digest $installed) -ceq $pins.next.agent -and [IO.File]::ReadAllText($launch) -ceq $expected -and (Digest $credential) -ceq $before) 'real one-click v2 upgrade preserved exact launch bytes except SHA and paired credential'
    Check-Private $launch 0x0013019f
    Check-Private $credential 0x0013019f
    $null=Run-Installer $old @{Prefix=$prefix} @() $false 'downgrade refused'
    $null=Run-Installer $new @{Prefix=$prefix} @() $true 'already up to date'
    Check ([IO.File]::ReadAllText($launch) -ceq $expected -and (Digest $credential) -ceq $before) 'downgrade refusal/newer same-version no-op retained grants and pair'
    # Native print only; no Task Scheduler registration, elevation or reboot.
    $definition=Run-Binary $installed @('service','--boot','--prefix',$prefix)
    [xml]$task=$definition
    $ns=[Xml.XmlNamespaceManager]::new($task.NameTable);$ns.AddNamespace('t','http://schemas.microsoft.com/windows/2004/02/mit/task')
    $exec=$task.SelectSingleNode('//t:Exec',$ns)
    Check ($task.SelectSingleNode('//t:UserId',$ns).InnerText -eq $expectedSid -and $task.SelectSingleNode('//t:LogonType',$ns).InnerText -eq 'Password' -and $task.SelectSingleNode('//t:RunLevel',$ns).InnerText -eq 'LeastPrivilege' -and $exec.Arguments.Contains('remote --resume-only --prefix')) 'native boot definition exact ordinary-account resume-only, not registered'
    $prefixArg=$exec.Arguments.Substring('remote --resume-only --prefix '.Length).Trim('"')
    $resumeOut=Join-Path $base 'resume.out'
    $resumeErr=Join-Path $base 'resume.err'
    $barrier=Join-Path $base 'active-resume-ready'
    $release=Join-Path $base 'active-resume-release'
    $resumed=Start-Process -FilePath $exec.Command -ArgumentList @('remote','--resume-only','--prefix',('"{0}"' -f $prefixArg)) -WorkingDirectory $prefix -PassThru -RedirectStandardOutput $resumeOut -RedirectStandardError $resumeErr
    $null=$resumed.Handle
    try{
        $until=[DateTime]::UtcNow.AddSeconds(25)
        while(-not(Test-Path -LiteralPath $barrier) -and -not $resumed.HasExited -and [DateTime]::UtcNow -lt $until){Start-Sleep -Milliseconds 100}
        Check ((Test-Path -LiteralPath $barrier) -and -not $resumed.HasExited) 'actual resumed v2 device held active by synthetic wire barrier'
        $null=Run-Binary $installed @('service','--prefix',$prefix) $false 'another process uses this device state'
        Check (-not $resumed.HasExited) 'active native v2 scope lock refuses service validation without stopping device'
        $global:AicOneclickFixtureAnswers=[Collections.Generic.Queue[string]]::new()
        $activeError=$null;$activeOutput=''
        try{$activeOutput=(& $new -Prefix $prefix 6>&1|Out-String)}catch{$activeError=$_.Exception.Message}
        finally{$global:AicOneclickFixtureAnswers=$null}
        Add-Content -LiteralPath $report -Value ("ACTIVE REPEAT OBSERVED "+(($activeOutput+' '+$activeError) -replace '[A-Za-z0-9_-]{40,}','[redacted]'))
        $safeNoOp=$null -eq $activeError -and $activeOutput.Contains('already up to date')
        $safeRefusal=$null -ne $activeError -and $activeError -match 'another process uses this device state|being used by another process|access is denied|sharing violation'
        Check (($safeNoOp -or $safeRefusal) -and -not $resumed.HasExited -and [IO.File]::ReadAllText($launch) -ceq $expected -and (Digest $installed) -ceq $pins.next.agent -and (Digest $credential) -ceq $before) 'active same-version wrapper observed only safe no-op or lock refusal, exact artifact/pair/receipt retained'
    }finally{
        [IO.File]::WriteAllText($release,'continue exact synthetic resumed device',$utf8)
        if(-not $resumed.HasExited){[void]$resumed.WaitForExit(20000)}
    }
    Check ($resumed.HasExited -and $resumed.ExitCode -eq 0) 'actual resumed native device exited gracefully after barrier release'
    $out=[IO.File]::ReadAllText($resumeOut)+[IO.File]::ReadAllText($resumeErr)
    Check ($out.Contains('Device ready') -and -not $out.Contains('Pairing code:') -and (Digest $credential) -ceq $before -and [IO.File]::ReadAllText((Join-Path $second 'resumed.txt')) -ceq 'RESUMED') 'actual resumed v2 native wire retained pair and multi-root authorization'
    $null=Run-Binary $installed @('remote','--logout','--prefix',$prefix) $false 'remote logout receipt mismatch'
    Check ((Digest $credential) -ceq $before) 'wrong synthetic revocation receipt retained pairing'
    $null=Run-Binary $installed @('remote','--logout','--prefix',$prefix) $true 'saved credential removed'
    Check (-not(Test-Path -LiteralPath $credential)) 'matching synthetic revocation removed pair'
    Check (@(Get-ChildItem -LiteralPath $localHome -Filter 'aic-download-*' -Directory -Force).Count -eq 0) 'no synthetic installer download staging left'

} catch {
    Add-Content -LiteralPath $report -Value ("FAIL " + ($_.Exception.Message -replace '[A-Za-z0-9_-]{40,}','[redacted]'))
    $failed = $true
} finally {
    if($cert){
        try{AssertFixtureCAAbsent}catch{Add-Content -LiteralPath $report -Value 'FAIL unexpected synthetic CA trust';$failed=$true}
        $cert.Dispose()
    }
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
    $body = $body.Replace('__FIXTURE__',$fixture).Replace('__ORIGIN__',$ready.origin).Replace('__SID__',$sid).Replace('__CA_PIN__',$caPin).Replace('__WRONG_CA_PIN__',$wrongCaPin).Replace('__PYTHON__',$python).Replace('__PYTHON_PIN__',$pythonPin).Replace('__ADAPTER_PIN__',$adapterPin)
    # CreateProcessWithLogonW has a small command-line bound. Use a short
    # -File invocation, not an oversized encoded command. No policy bypass.
    $scriptPath = Join-Path $fixture 'standard-test.ps1'
    [IO.File]::WriteAllText($scriptPath,$body,[Text.UTF8Encoding]::new($true))
    $standard = Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Credential $cred -LoadUserProfile -WorkingDirectory $fixture -ArgumentList @('-NoProfile','-NonInteractive','-File',('"{0}"' -f $scriptPath)) -PassThru
    $null=$standard.Handle
    Write-Output 'OBSERVATION normal standard-account logon process started'
    $deadline = [DateTime]::UtcNow.AddSeconds(360)
    while (-not $standard.WaitForExit(3000)) {
        Show-Evidence
        if ([DateTime]::UtcNow -ge $deadline) { throw 'standard-user synthetic agent test timed out' }
    }
    Show-Evidence
    if ($null -eq $standard.ExitCode -or $standard.ExitCode -ne 0) { throw 'standard-user actual foreground agent assertions failed' }
    $counts = Get-Content -LiteralPath (Join-Path $mockDir 'stats.json') -Raw | ConvertFrom-Json
    Assert ($counts.start -eq 1 -and $counts.poll -eq 1 -and $counts.ws -eq 2 -and $counts.scope_checks -eq 31 -and $counts.resume_checks -eq 7 -and $counts.shutdown -eq 2 -and $counts.revoke -eq 2 -and $counts.errors -eq 0 -and $counts.download_first -eq 4 -and $counts.download_next -eq 1 -and $counts.tls_probe -eq 1) 'actual Windows standard-account one-click HTTPS package and installed v2 WSS lifecycle counts'
    Get-Content -LiteralPath (Join-Path $mockDir 'server.out') | Write-Output
} catch {
    $primaryFailure = $_.Exception.Message -replace '[A-Za-z0-9_-]{40,}','[redacted]'
    Write-Output ("FAIL primary: " + $primaryFailure)
    Show-Evidence
    # Emit only bounded sanitized fixture process diagnostics, never raw
    # synthetic bearer/code/key contents or parent environment variables.
    foreach($streamName in @('server.out','server.err')){
        $outPath=Join-Path $mockDir $streamName
        if(Test-Path -LiteralPath $outPath){
            Write-Output ('MOCK PROCESS '+$streamName)
            Get-Content -LiteralPath $outPath|Select-Object -Last 40|ForEach-Object {
                $line=($_ -replace '[A-Za-z0-9_-]{40,}','[redacted]')
                if($line.Length -gt 500){$line=$line.Substring(0,500)+'[truncated]'}
                Write-Output $line
            }
        }
    }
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
